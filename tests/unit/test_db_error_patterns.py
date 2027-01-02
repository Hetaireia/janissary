"""Which database-error texts are recognised, and the exact set of patterns.

A pattern that is removed or narrowed can lose real findings without any other
test failing, so a change has to be made here as well.
"""

import pytest

from janissary.detection.analyzer import DB_ERROR_PATTERNS

EXPECTED = {
    "mysql": {
        r"You have an error in your SQL syntax",
        r"Warning:\s+mysql_",
        r"MySqlException",
        r"com\.mysql\.jdbc",
        r"check the manual that corresponds to your MySQL",
        r"#10(?:64|54)\b(?=.{0,200}\bSQL\b)",
        r"Unknown column '[^']+' in",
    },
    "postgresql": {
        r"PostgreSQL.{0,40}(error|ERROR)",
        r"pg_query\(\)",
        r"PG::SyntaxError",
        r"ERROR:\s+syntax error at or near",
        r"org\.postgresql\.util\.PSQLException",
        r"unterminated quoted string at or near",
    },
    "hsqldb": {
        r"unexpected token:",
        r"unexpected end of statement",
        r"user lacks privilege or object not found",
        r"org\.hsqldb\.\w*Exception",
        r"java\.sql\.SQLSyntaxErrorException",
    },
    "mssql": {
        r"Microsoft OLE DB Provider for SQL Server",
        r"Unclosed quotation mark after the character string",
        r"System\.Data\.SqlClient\.SqlException",
        r"Incorrect syntax near",
        r"SQLServer JDBC Driver",
        r"mssql_query\(\)",
    },
    "oracle": {
        r"(?<![A-Za-z0-9_-])ORA-\d{5}(?!\d)",
        r"oracle\.jdbc",
        r"quoted string not properly terminated",
    },
    "sqlite": {
        r"SQLite3::",
        r"sqlite3\.OperationalError",
        r"unrecognized token:",
        r"SQLite/JDBCDriver",
        r"\[SQLITE_ERROR\]",
    },
}


def _databases(text):
    return [
        name
        for name, patterns in DB_ERROR_PATTERNS.items()
        if any(p.search(text) for p in patterns)
    ]


def test_the_set_of_patterns_is_the_expected_one():
    actual = {k: {p.pattern for p in v} for k, v in DB_ERROR_PATTERNS.items()}
    assert actual == EXPECTED


@pytest.mark.parametrize(
    "text",
    [
        "ORA-01756: x",  # had a pattern of its own before PR #150
        "ORA-00933: x",  # the same
        "ORA-00942: table or view does not exist",
        "<b>ORA-00942</b>",
        "java.sql.SQLException:ORA-00942",
    ],
)
def test_a_standalone_oracle_code_is_recognised(text):
    assert _databases(text) == ["oracle"]


@pytest.mark.parametrize("text", ["SKU FLORA-12345", "ref ORA-123456"])
def test_part_of_a_longer_code_is_not_an_oracle_error(text):
    assert _databases(text) == []


@pytest.mark.parametrize("number", ["#1064", "#1054"])
def test_a_mysql_number_needs_sql_after_it(number):
    assert _databases(f"{number} - error in the SQL statement") == ["mysql"]
    assert _databases(f"Order {number} has shipped") == []
