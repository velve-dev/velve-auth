import type { Driver } from "../db/driver.js";
import { assertIdentifier, assertSchemaName } from "../db/identifier.js";
import { coreTableNameSet, namesTableOfPlugin } from "../db/migrations/index.js";
import {
	runAsThePluginRole,
	runAsThePluginRoleInsideATransaction,
	runInsideASavepoint,
} from "./database-role.js";
import type { PluginConnection } from "./login-connection.js";

class ForeignTableError extends Error {
	readonly code = "plugin_table_not_its_own";

	constructor(message: string) {
		super(message);
		this.name = "ForeignTableError";
	}
}

//keywords are patterns as the static sql scan would read a keyword literal as sql
const READABLE_STATEMENT = /^(?:select|insert|update|delete|with)$/;
const OPENS_A_TABLE_LIST = /^(?:from|join|into|using|table)$/;
const WRITES_THROUGH_A_NAMED_TABLE = /^update$/;
//the words that close a table list are not claimed complete (E-762)
const CLOSES_A_TABLE_LIST =
	/^(?:where|group|order|having|limit|offset|fetch|window|on|set|select|returning|union|intersect|except|values|for|as|with|do|and|or|not)$/;

//a function that leaves the plugin role, runs sql text or reads a relation it is named in text must be refused by its name (E-2454)
const LEAVES_THE_ROLE_OR_RUNS_TEXT = new Set([
	"set_config",
	"query_to_xml",
	"query_to_xmlschema",
	"query_to_xml_and_xmlschema",
	"cursor_to_xml",
	"cursor_to_xmlschema",
	"table_to_xml",
	"table_to_xmlschema",
	"table_to_xml_and_xmlschema",
	"schema_to_xml",
	"schema_to_xmlschema",
	"schema_to_xml_and_xmlschema",
	"database_to_xml",
	"database_to_xmlschema",
	"database_to_xml_and_xmlschema",
	"ts_stat",
	"ts_rewrite",
]);
//every function of the dblink extension runs sql text or opens a connection that can
const RUNS_TEXT_ON_ITS_OWN_CONNECTION = /^dblink/;

const PLAIN_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
const IDENTIFIER_OR_QUALIFIED = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$/;
const TOKEN = /[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*|\$\d+|\S/g;
const NOT_A_PLACEHOLDER_DOLLAR = /\$(?!\d)/;
//an e after a digit must count as the prefix of an escape string as postgresql 14 reads it so (E-3940)
const CONTINUES_AN_IDENTIFIER = /[A-Za-z_$\u0080-\uffff]/;
const LEADING_WORD = /^\s*([A-Za-z_][A-Za-z0-9_]*)/;

interface ReadPiece {
	readonly text: string;
	readonly next: number;
}

function readStringLiteral(sql: string, start: number): ReadPiece | null {
	let index = start + 1;
	while (index < sql.length) {
		if (sql[index] !== "'") {
			index += 1;
			continue;
		}
		if (sql[index + 1] === "'") {
			index += 2;
			continue;
		}
		return { text: " '' ", next: index + 1 };
	}
	return null;
}

//a quoted core table name must read as the core table it names
function readQuotedName(sql: string, start: number): ReadPiece | null {
	let name = "";
	let index = start + 1;
	while (index < sql.length) {
		if (sql[index] !== '"') {
			name += sql[index];
			index += 1;
			continue;
		}
		if (sql[index + 1] === '"') {
			name += '"';
			index += 2;
			continue;
		}
		return PLAIN_IDENTIFIER.test(name) ? { text: name, next: index + 1 } : null;
	}
	return null;
}

//a line comment ends at a carriage return as well as at a newline (E-3940)
const ENDS_A_LINE = /[\n\r]/g;

function readLineComment(sql: string, start: number): ReadPiece {
	ENDS_A_LINE.lastIndex = start;
	const end = ENDS_A_LINE.exec(sql);
	return { text: " ", next: end === null ? sql.length : end.index };
}

function readBlockComment(sql: string, start: number): ReadPiece | null {
	let depth = 0;
	let index = start;
	while (index < sql.length) {
		if (sql.startsWith("/*", index)) {
			depth += 1;
			index += 2;
			continue;
		}
		if (sql.startsWith("*/", index)) {
			depth -= 1;
			index += 2;
			if (depth === 0) {
				return { text: " ", next: index };
			}
			continue;
		}
		index += 1;
	}
	return null;
}

//a quote after e or u& opens a form whose end depends on escapes and must be refused (E-3940)
function opensAnEscapingForm(sql: string, quote: number): boolean {
	const before = sql[quote - 1] ?? "";
	const twoBefore = sql[quote - 2] ?? "";
	if (before === "&") {
		return twoBefore === "u" || twoBefore === "U";
	}
	return (before === "e" || before === "E") && !CONTINUES_AN_IDENTIFIER.test(twoBefore);
}

function pieceAt(sql: string, index: number): ReadPiece | null {
	const character = sql[index] ?? "";
	if ((character === "'" || character === '"') && opensAnEscapingForm(sql, index)) {
		return null;
	}
	if (character === "'") {
		return readStringLiteral(sql, index);
	}
	if (character === '"') {
		return readQuotedName(sql, index);
	}
	if (character === "-" && sql[index + 1] === "-") {
		return readLineComment(sql, index);
	}
	if (character === "/" && sql[index + 1] === "*") {
		return readBlockComment(sql, index);
	}
	return { text: character, next: index + 1 };
}

//text that cannot be read to the end must be refused and never read as empty (E-751)
function readableCode(sql: string): string | null {
	let read = "";
	let index = 0;
	while (index < sql.length) {
		const piece = pieceAt(sql, index);
		if (piece === null) {
			return null;
		}
		read += piece.text;
		index = piece.next;
	}
	//a name split by spaces, newlines or comments must still read as one name (E-762)
	return read.replace(/\s*\.\s*/g, ".");
}

function namesAnOwnTable(reference: string, pluginId: string, schema: string): boolean {
	const parts = reference.toLowerCase().split(".");
	if (parts.length > 2) {
		return false;
	}
	const table = parts.at(-1) ?? "";
	const qualifier = parts.length === 2 ? parts[0] : schema;
	return qualifier === schema && namesTableOfPlugin(table, pluginId);
}

function namesTheCoreSchema(token: string, pluginId: string, schema: string): boolean {
	const parts = token.toLowerCase().split(".");
	return parts.length >= 2 && parts[0] === schema && !(parts[1] ?? "").startsWith(`${pluginId}_`);
}

//a core table must be refused by its name wherever the name stands (E-762)
function namesACoreTable(token: string, coreTables: ReadonlySet<string>): boolean {
	return token
		.toLowerCase()
		.split(".")
		.some((part) => coreTables.has(part));
}

function namesAnEscapingFunction(token: string): boolean {
	return token
		.toLowerCase()
		.split(".")
		.some(
			(part) =>
				LEAVES_THE_ROLE_OR_RUNS_TEXT.has(part) || RUNS_TEXT_ON_ITS_OWN_CONNECTION.test(part),
		);
}

function refuse(pluginId: string, schema: string, what: string): never {
	throw new ForeignTableError(
		`plugin ${pluginId} may reach tables named ${pluginId}_… in schema ${schema} and no others, not ${what}`,
	);
}

//a conflict clause and a row locking clause name no table of their own (E-768)
function opensATableList(tokens: readonly string[], position: number): boolean {
	const word = tokens[position]?.toLowerCase() ?? "";
	const before = tokens[position - 1]?.toLowerCase() ?? "";
	if (OPENS_A_TABLE_LIST.test(word)) {
		return true;
	}
	return WRITES_THROUGH_A_NAMED_TABLE.test(word) && before !== "do" && before !== "for";
}

function endsTheTableList(token: string): boolean {
	const word = token.toLowerCase();
	return CLOSES_A_TABLE_LIST.test(word) || OPENS_A_TABLE_LIST.test(word) || token === ")";
}

function targetAt(tokens: readonly string[], index: number): { name: string; next: number } {
	const token = tokens[index] ?? "";
	return token.toLowerCase() === "only"
		? { name: tokens[index + 1] ?? "", next: index + 2 }
		: { name: token, next: index + 1 };
}

//a column list or alias list is skipped whole and never read as a table list (E-2455)
function afterTheMatchingBracket(tokens: readonly string[], open: number): number {
	let depth = 0;
	for (let index = open; index < tokens.length; index += 1) {
		depth += tokens[index] === "(" ? 1 : tokens[index] === ")" ? -1 : 0;
		if (depth === 0) {
			return index + 1;
		}
	}
	return tokens.length;
}

//every entry of a comma separated table list must count as a table position (E-762)
function tableListAfter(tokens: readonly string[], position: number): readonly string[] {
	const targets: string[] = [];
	let index = position + 1;
	let expectingATable = true;
	while (index < tokens.length && !(!expectingATable && endsTheTableList(tokens[index] ?? ""))) {
		if (expectingATable) {
			const target = targetAt(tokens, index);
			targets.push(target.name);
			expectingATable = false;
			index = target.next;
			continue;
		}
		if (tokens[index] === "(") {
			index = afterTheMatchingBracket(tokens, index);
			continue;
		}
		expectingATable = tokens[index] === ",";
		index += 1;
	}
	return targets;
}

//plugin text must hold no semicolon as a statement without parameters may run as a simple query (E-3941)
function assertTextCanHoldOneStatementOnly(sql: string, pluginId: string, schema: string): void {
	if (sql.includes(";")) {
		refuse(pluginId, schema, "a semicolon anywhere in its text, a literal or a comment included");
	}
	if (sql.includes("\\")) {
		refuse(pluginId, schema, "a backslash, which an escape string reads as the escape of a quote");
	}
}

function assertStatementIsWalkable(code: string, pluginId: string, schema: string): void {
	if (NOT_A_PLACEHOLDER_DOLLAR.test(code)) {
		refuse(pluginId, schema, "a dollar sign that is not a parameter placeholder");
	}
	const leading = LEADING_WORD.exec(code)?.[1]?.toLowerCase() ?? "";
	if (!READABLE_STATEMENT.test(leading)) {
		refuse(pluginId, schema, `a ${leading === "" ? "nameless" : leading.toUpperCase()} statement`);
	}
}

function assertTargetIsTheirs(target: string, pluginId: string, schema: string): void {
	if (target === "(") {
		return;
	}
	if (target === "" || !IDENTIFIER_OR_QUALIFIED.test(target)) {
		refuse(pluginId, schema, `a table position holding ${target === "" ? "nothing" : target}`);
	}
	if (!namesAnOwnTable(target, pluginId, schema)) {
		refuse(pluginId, schema, target);
	}
}

function assertEveryTokenIsTheirs(
	tokens: readonly string[],
	pluginId: string,
	schema: string,
	coreTables: ReadonlySet<string>,
): void {
	for (const [position, token] of tokens.entries()) {
		if (namesACoreTable(token, coreTables) || namesTheCoreSchema(token, pluginId, schema)) {
			refuse(pluginId, schema, token);
		}
		if (namesAnEscapingFunction(token)) {
			refuse(pluginId, schema, `the function ${token}`);
		}
		if (opensATableList(tokens, position)) {
			for (const target of tableListAfter(tokens, position)) {
				assertTargetIsTheirs(target, pluginId, schema);
			}
		}
	}
}

//the prefix bound is a guardrail against accidents and not a sandbox (E-738)
function assertEveryTableCarriesThePluginPrefix(
	sql: string,
	pluginId: string,
	schema: string,
	coreTables: ReadonlySet<string>,
): void {
	assertTextCanHoldOneStatementOnly(sql, pluginId, schema);
	const code = readableCode(sql);
	if (code === null) {
		refuse(
			pluginId,
			schema,
			"a statement whose quoting does not close or opens an escape or unicode escape string",
		);
	}
	assertStatementIsWalkable(code, pluginId, schema);
	assertEveryTokenIsTheirs(code.match(TOKEN) ?? [], pluginId, schema, coreTables);
}

export interface OwnTables {
	query<Row>(sql: string, params: readonly unknown[]): Promise<Row[]>;
}

export function createOwnTables(options: {
	readonly driver: Driver;
	readonly schema: string;
	readonly pluginId: string;
	readonly databaseRole?: string;
	readonly pluginConnection?: PluginConnection;
	readonly insideATransaction?: boolean;
}): OwnTables {
	const schema = assertSchemaName(options.schema);
	const pluginId = assertIdentifier(options.pluginId);
	const coreTables = coreTableNameSet();
	//a refusal must be a rejection and never a synchronous throw (E-747)
	return Object.freeze({
		query: async <Row>(sql: string, params: readonly unknown[]): Promise<Row[]> => {
			assertEveryTableCarriesThePluginPrefix(sql, pluginId, schema, coreTables);
			//a login with no way back to the library role needs no role switch (E-2640)
			if (options.pluginConnection !== undefined) {
				await options.pluginConnection.verifiedFrom(options.driver);
				return options.pluginConnection.driver.query<Row>(sql, [...params]);
			}
			//without a role the statement check is the only bound (E-2450)
			if (options.databaseRole === undefined) {
				return options.insideATransaction === true
					? runInsideASavepoint(options.driver, () => options.driver.query<Row>(sql, [...params]))
					: options.driver.query<Row>(sql, [...params]);
			}
			return options.insideATransaction === true
				? runAsThePluginRoleInsideATransaction<Row>(
						options.driver,
						options.databaseRole,
						sql,
						params,
					)
				: runAsThePluginRole<Row>(options.driver, options.databaseRole, sql, params);
		},
	});
}

export function createNoOwnTables(): OwnTables {
	return Object.freeze({
		query: <Row>(): Promise<Row[]> =>
			Promise.reject(new ForeignTableError("a core route owns no tables of its own")),
	});
}
