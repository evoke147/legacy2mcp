from pathlib import Path

import pytest

from legacy2mcp.analysis.analyzers import c
from legacy2mcp.analysis.model import RISK_LEVELS, SideEffect
from legacy2mcp.analysis.risk import rules
from legacy2mcp.analysis.walk import LANGUAGE_BY_EXT, SourceFile

pytestmark = pytest.mark.skipif(
    not c.available(), reason="tree-sitter-c optional dependency is not installed"
)


def analyze(tmp_path: Path, rel: str, text: str):
    source = SourceFile(path=tmp_path / Path(rel).name, rel=rel, language="c")
    return c.CAnalyzer().analyze(source, text)


def test_c_extensions_are_walked():
    assert LANGUAGE_BY_EXT[".c"] == LANGUAGE_BY_EXT[".h"] == LANGUAGE_BY_EXT[".pc"] == "c"


def test_availability_is_boolean():
    assert isinstance(c.available(), bool)


def test_functions_calls_and_includes(tmp_path: Path):
    result = analyze(
        tmp_path,
        "billing.c",
        """#include <stdio.h>
#include "billing.h"

static int total_for(int customer_id, const char *currency)
{
    return lookup(customer_id);
}

int main(int argc, char **argv)
{
    printf("%d\\n", total_for(7, "EUR"));
    return 0;
}
""",
    )
    assert result.module.language == "c"
    assert result.module.name == "billing"
    assert result.module.parse_error is None
    assert set(result.module.imports) == {"stdio.h", "billing.h"}

    functions = {f.qualname: f for f in result.module.functions}
    assert set(functions) == {"total_for", "main"}
    assert [p.name for p in functions["total_for"].params] == ["customer_id", "currency"]
    assert functions["total_for"].calls == ["lookup"]
    assert [p.name for p in functions["main"].params] == ["argc", "argv"]
    assert functions["main"].calls == ["printf", "total_for"]
    assert functions["main"].call_sites["total_for"] == 11


def test_broken_c_records_parse_error_instead_of_crashing(tmp_path: Path):
    result = analyze(tmp_path, "broken.c", "int main(void) { return 0 }\n")
    assert result.module.parse_error is not None


def test_process_effects_and_shared_rule():
    reason = "runs a program outside the analyzed code; verify its effects"
    for op in ("read", "write", "unknown"):
        literal = SideEffect(kind="process", op=op, call="system", line=1,
                             detail="ls", verb="system")
        assert rules.classify_effect(literal) == (RISK_LEVELS[1], reason)
    dynamic = SideEffect(kind="process", op="write", call="system", line=1,
                         detail="ping -c1 ?", verb="dynamic")
    assert rules.classify_effect(dynamic) == (RISK_LEVELS[2], reason)
    xp_cmdshell = SideEffect(kind="process", op="write", call="xp_cmdshell", line=1,
                             detail="xp_cmdshell", verb="xp_cmdshell")
    assert rules.classify_effect(xp_cmdshell) == (RISK_LEVELS[2], reason)


def effects(result):
    return [(e.kind, e.op, e.detail, e.verb)
            for f in result.module.functions for e in f.side_effects]


def test_cgi_delete_route_is_high_risk_shape(tmp_path: Path):
    result = analyze(
        tmp_path,
        "cgi-bin/delete_order.c",
        """#include <stdlib.h>
#include <string.h>
#include <libpq-fe.h>

int main(void)
{
    const char *method = getenv("REQUEST_METHOD");
    const char *query = getenv("QUERY_STRING");
    if (strcmp(method, "DELETE") == 0 && strstr(query, "id=")) {
        PQexec(conn, "DELETE FROM orders WHERE id = 7");
    }
    return 0;
}
""",
    )
    assert len(result.entry_points) == 1
    entry = result.entry_points[0]
    assert (entry.kind, entry.framework) == ("http_route", "cgi")
    assert (entry.method, entry.path) == ("DELETE", "/cgi-bin/delete_order")
    assert entry.handler == "cgi-bin/delete_order.c::main"
    assert [p.name for p in entry.params] == ["id"]
    assert entry.params[0].location == "query"
    assert effects(result) == [("db", "write", "orders", "DELETE")]


def test_cgi_without_method_comparison_has_no_method(tmp_path: Path):
    result = analyze(
        tmp_path,
        "report.c",
        """#include <stdlib.h>
int main(void)
{
    const char *query = getenv("QUERY_STRING");
    PQexec(conn, "SELECT id FROM orders");
    return query != 0;
}
""",
    )
    assert len(result.entry_points) == 1
    assert result.entry_points[0].method is None
    assert result.entry_points[0].path == "/report"
    assert effects(result) == [("db", "read", "orders", "SELECT")]


def test_plain_library_and_plain_main_are_not_routes(tmp_path: Path):
    library = analyze(tmp_path, "util.c", "int add(int a, int b) { return a + b; }\n")
    assert library.entry_points == []
    program = analyze(tmp_path, "tool.c",
                      "int main(void) { return add(1, 2); }\n")
    assert program.entry_points == []


def test_daemon_entry_point(tmp_path: Path):
    result = analyze(
        tmp_path,
        "server.c",
        """int main(void)
{
    int fd = socket(2, 1, 0);
    bind(fd, addr, len);
    listen(fd, 5);
    while (1) { accept(fd, 0, 0); }
}
""",
    )
    assert len(result.entry_points) == 1
    assert result.entry_points[0].framework == "daemon"
    assert result.entry_points[0].handler == "server.c::main"


def test_built_sql_and_process_are_dynamic(tmp_path: Path):
    result = analyze(
        tmp_path,
        "admin.c",
        """#include <stdio.h>
#include <stdlib.h>
int main(void)
{
    char sql[256];
    snprintf(sql, sizeof sql, "UPDATE accounts SET balance = %d", amount);
    mysql_query(db, sql);
    system("tar czf /tmp/backup.tgz /var/data");
    char cmd[256];
    snprintf(cmd, sizeof cmd, "ping -c1 %s", host);
    system(cmd);
    popen("echo hi", "r");
    return 0;
}
""",
    )
    found = effects(result)
    assert ("db", "write", "accounts", "UPDATE (interpolated)") in found
    assert ("process", "write", "tar czf /tmp/backup.tgz /var/data", "system") in found
    assert ("process", "write", "ping -c1 ?", "dynamic") in found
    assert ("process", "write", "echo hi", "popen") in found


def test_curl_file_and_sendmail_effects(tmp_path: Path):
    result = analyze(
        tmp_path,
        "charge.c",
        """#include <stdio.h>
int charge(void)
{
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, "https://api.example.com/charge");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data);
    curl_easy_perform(curl);
    FILE *log = fopen("/var/log/app.log", "a");
    FILE *in = fopen("/etc/app.conf", "r");
    unlink("/tmp/stale.lock");
    popen("/usr/sbin/sendmail -t", "w");
    return log != 0 && in != 0;
}
""",
    )
    found = effects(result)
    assert ("http_out", "write", "https://api.example.com/charge", "post") in found
    assert ("file", "write", "/var/log/app.log", "fopen") in found
    assert ("file", "write", "/tmp/stale.lock", "delete") in found
    assert ("email", "write", "/usr/sbin/sendmail -t", "popen") in found
    assert all(detail != "/etc/app.conf" for _k, _o, detail, _v in found)


def test_exec_sql_embedded_statements(tmp_path: Path):
    result = analyze(
        tmp_path,
        "billing.pc",
        """#include <stdio.h>

int charge(int customer_id)
{
    EXEC SQL BEGIN DECLARE SECTION;
    int id;
    EXEC SQL END DECLARE SECTION;
    EXEC SQL SELECT name INTO :name FROM customers WHERE id = :customer_id;
    EXEC SQL DELETE FROM billing
        WHERE customer_id = :customer_id;
    EXEC SQL COMMIT;
    return 0;
}
""",
    )
    assert result.module.parse_error is None
    found = [(e.kind, e.op, e.detail, e.verb, e.line)
             for f in result.module.functions for e in f.side_effects]
    assert ("db", "read", "customers", "SELECT", 8) in found
    assert ("db", "write", "billing", "DELETE", 9) in found
    assert ("db", "write", "", "commit", 11) in found
    assert len(found) == 3


def test_exec_sql_inside_comment_or_string_is_ignored(tmp_path: Path):
    result = analyze(
        tmp_path,
        "notes.c",
        """/* EXEC SQL DELETE FROM secrets; */
int main(void)
{
    const char *note = "EXEC SQL DELETE FROM secrets;";
    return note != 0;
}
""",
    )
    assert effects(result) == []
