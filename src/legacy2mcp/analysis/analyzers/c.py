"""
C analyzer for `legacy2mcp analyze`, built on tree-sitter. Nothing from
the scanned repo is compiled or executed, and no C toolchain is needed.

Per file it extracts the functions defined in it, the calls each function
makes, and the headers it includes. CGI and daemon entry points and the
side effects of the calls a function makes (embedded SQL, libpq/MySQL/
ODBC/SQLite, libcurl, file I/O, and process execution through
system()/popen()/exec) are recognised on top of that skeleton.

Macros are not expanded: tree-sitter parses the source as written, so a
call hidden behind a macro definition is seen where the macro is defined,
not where it is used. docs/analyze.md lists that and the other limits.
"""

from __future__ import annotations

import re
import warnings

from legacy2mcp.analysis.analyzers.base import FileResult
from legacy2mcp.analysis.analyzers.common import sql_effect
from legacy2mcp.analysis.model import (
    INTERPOLATED_SQL_SUFFIX,
    EntryPoint,
    Function,
    MethodBranch,
    Module,
    Param,
    SideEffect,
)
from legacy2mcp.analysis.walk import SourceFile

try:
    import tree_sitter
    import tree_sitter_c
except ImportError:  # pragma: no cover - exercised only without the extra installed
    tree_sitter = None
    tree_sitter_c = None

# Environment variables a CGI program reads its request from. Reading one
# in a file with a main() (or living under cgi-bin/) makes that main() the
# handler of one route at the file's own path.
_CGI_ENV_VARS = {
    "REQUEST_METHOD", "QUERY_STRING", "CONTENT_LENGTH", "CONTENT_TYPE",
    "PATH_INFO", "SCRIPT_NAME", "HTTP_COOKIE",
}
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

# Calls that run SQL, mapped to the argument holding the statement.
_DB_SQL_CALLS = {
    "PQexec": 1, "PQexecParams": 1, "PQsendQuery": 1, "PQsendQueryParams": 1,
    "mysql_query": 1, "mysql_real_query": 1, "mysql_stmt_prepare": 1,
    "sqlite3_exec": 1, "sqlite3_prepare": 1, "sqlite3_prepare_v2": 1,
    "sqlite3_prepare_v3": 1,
    "SQLExecDirect": 1, "SQLExecDirectA": 1, "SQLExecDirectW": 1,
    "SQLPrepare": 1, "SQLPrepareA": 1, "SQLPrepareW": 1,
    "OCIStmtPrepare": 2,
}
# Calls that run a statement prepared somewhere this file cannot see.
_DB_PREPARED_CALLS = {"OCIStmtExecute", "SQLExecute", "mysql_stmt_execute", "sqlite3_step"}

# Calls that run another program, mapped to the argument holding the
# command. The shared `process` kind: op is always "write", a fixed
# command keeps the call name as its verb, and a command built from
# anything else is verb "dynamic" (see risk/rules.py).
_PROCESS_CALLS = {
    "system": 0, "_wsystem": 0, "popen": 0, "_popen": 0, "_wpopen": 0,
    "execv": 0, "execve": 0, "execvp": 0, "execvpe": 0,
    "execl": 0, "execle": 0, "execlp": 0,
    "posix_spawn": 0, "posix_spawnp": 0,
    "WinExec": 0,
}
# execl-style calls list their arguments one by one after the program.
_PROCESS_LIST_CALLS = {"execl", "execle", "execlp"}

_FILE_WRITE_CALLS = {
    "unlink", "remove", "rename", "mkdir", "rmdir", "chmod", "truncate",
    "symlink", "link", "utime", "chown", "mkfifo", "creat",
}
_FILE_DELETE_CALLS = {"unlink", "remove", "rmdir"}

# cgic-style form readers: the first argument names the field.
_CGI_FORM_CALLS = {
    "cgiFormString", "cgiFormInteger", "cgiFormDouble", "cgiFormCheckboxSingle",
    "cgiFormSelectSingle", "cgiFormFileName", "cgiCookieString",
}

_FORMAT_SPEC_RE = re.compile(r"%(?:\d+\$)?[-+ #0]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlLqjzt]*[diouxXeEfFgGaAcspn%]")
_PARAM_IN_LITERAL_RE = re.compile(r"(?:^|[?&])\s*([A-Za-z_][\w-]*)=")


def _build_language():
    """Build the C language, or return None when it cannot be built.

    Any failure to build the language is reported as "not available"
    instead of escaping into the caller, so a broken grammar install
    cannot take down analysis of the other languages.
    """
    if tree_sitter is None or tree_sitter_c is None:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            return tree_sitter.Language(tree_sitter_c.language())
    except Exception:  # noqa: BLE001 - a broken grammar must not stop analyze
        return None


def available() -> bool:
    return _build_language() is not None


# -- small tree helpers -----------------------------------------------------


def _text(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def _line(node) -> int:
    return node.start_point[0] + 1


def _walk(node):
    """Yield node and every descendant, in source order."""
    yield node
    for child in node.children:
        yield from _walk(child)


def _module_name(rel: str) -> str:
    return rel.rsplit(".", 1)[0] if "." in rel.rsplit("/", 1)[-1] else rel


def _declarator_name(node) -> str:
    """The identifier a declarator declares, unwrapping pointers, arrays,
    parentheses and the function declarator itself: `int (*handler)(void)`
    and `char *names[]` both name what they declare."""
    while node is not None:
        if node.type == "identifier":
            return _text(node)
        node = node.child_by_field_name("declarator")
    return ""


def _function_declarator(node):
    """The function_declarator inside a definition's declarator, or None
    when the definition declares something else (a variable, a typedef)."""
    while node is not None:
        if node.type == "function_declarator":
            return node
        node = node.child_by_field_name("declarator")
    return None


def _params(declarator) -> list[Param]:
    params: list[Param] = []
    parameters = declarator.child_by_field_name("parameters")
    if parameters is None:
        return params
    for child in parameters.children:
        if child.type != "parameter_declaration":
            continue  # punctuation, and the `...` of a variadic function
        name = _declarator_name(child.child_by_field_name("declarator"))
        if not name:
            continue  # `void`, or an unnamed prototype parameter
        type_node = child.child_by_field_name("type")
        params.append(Param(name=name, type=_text(type_node) or None))
    return params


def _call_name(node) -> str:
    """The callee of a call expression as a plain name: `helper(...)` is
    "helper", `ops->run(...)` is "run", and a call through a computed
    expression has no plain name."""
    function = node.child_by_field_name("function")
    while function is not None and function.type == "parenthesized_expression":
        function = function.children[1] if len(function.children) > 1 else None
    if function is None:
        return ""
    if function.type == "identifier":
        return _text(function)
    if function.type == "field_expression":
        return _text(function.child_by_field_name("field"))
    return ""


def _string_literal(node) -> str | None:
    """The value of a string literal (or adjacent literals, which C joins),
    or None when the node is not one."""
    if node is None:
        return None
    if node.type == "concatenated_string":
        parts = [_string_literal(child) for child in node.named_children]
        if any(part is None for part in parts):
            return None
        return "".join(parts)
    if node.type != "string_literal":
        return None
    out = []
    for child in node.children:
        if child.type == "string_content":
            out.append(_text(child))
        elif child.type == "escape_sequence":
            out.append(_escape(_text(child)))
    return "".join(out)


def _escape(sequence: str) -> str:
    simple = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\\": "\\",
              '\\"': '"', "\\'": "'", "\\0": "\0"}
    if sequence in simple:
        return simple[sequence]
    if sequence.startswith("\\x"):
        try:
            return chr(int(sequence[2:], 16))
        except ValueError:
            return "?"
    return sequence[-1:] or "?"


def _args(node) -> list:
    arguments = node.child_by_field_name("arguments")
    return list(arguments.named_children) if arguments is not None else []


def _template(node, env: dict) -> tuple[str | None, bool]:
    """(text, dynamic) for an expression used as a string: a literal is
    fixed, a variable is whatever it was last assigned in this function,
    and anything else is unknown and dynamic. Dynamic parts of a partly
    known string are written "?", as in the C++ analyzer."""
    if node is None:
        return None, True
    literal = _string_literal(node)
    if literal is not None:
        return literal, False
    if node.type == "identifier":
        return env.get(_text(node), (None, True))
    if node.type == "parenthesized_expression" and node.named_children:
        return _template(node.named_children[0], env)
    if node.type == "cast_expression":
        return _template(node.child_by_field_name("value"), env)
    return None, True


def _format_template(node, env: dict) -> tuple[str | None, bool]:
    """A printf-style format string as a template: each conversion that
    takes an argument becomes "?" and makes the result dynamic."""
    text, dynamic = _template(node, env)
    if text is None:
        return None, True
    out = []
    last = 0
    for match in _FORMAT_SPEC_RE.finditer(text):
        out.append(text[last:match.start()])
        if match.group(0) == "%%":
            out.append("%")
        else:
            out.append("?")
            dynamic = True
        last = match.end()
    out.append(text[last:])
    return "".join(out), dynamic


_EXEC_SQL_RE = re.compile(r"\bEXEC\s+(SQL|ORACLE)\b", re.IGNORECASE)
_HOST_VAR_RE = re.compile(r":[A-Za-z_]\w*(?::[A-Za-z_]\w*)?")
# EXEC SQL statements that declare or connect rather than touching data.
_EXEC_SQL_NO_EFFECT = {
    "CONNECT", "DECLARE", "INCLUDE", "WHENEVER", "BEGIN", "END", "OPTION",
    "TYPE", "VAR", "ALLOCATE", "FREE", "OPEN", "CLOSE", "FETCH",
}


def _blank_exec_sql(text: str) -> tuple[str, list[tuple[int, str]]]:
    """Blank embedded SQL so the C parser can read the file, keeping every
    newline (and so every line number) where it was.

    Returns the blanked text and the statements found as (line, sql),
    where line is the line of the EXEC keyword. Comments and string or
    character literals are skipped while scanning, so an EXEC SQL written
    inside one is left alone. Host variables (:id, :name:indicator) are
    bound parameters, not interpolation, and become "?" placeholders.
    """
    chars = list(text)
    statements: list[tuple[int, str]] = []
    i = 0
    size = len(text)
    while i < size:
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = size if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = size if end < 0 else end + 2
            continue
        if text[i] in "\"'":
            quote = text[i]
            i += 1
            while i < size:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote or text[i] == "\n":
                    i += 1
                    break
                i += 1
            continue
        match = _EXEC_SQL_RE.match(text, i)
        if match is None:
            i += 1
            continue
        end = _statement_end(text, match.end())
        if end is None:
            i = match.end()
            continue
        sql = text[match.end():end].strip()
        line = text.count("\n", 0, i) + 1
        if match.group(1).upper() == "SQL" and sql:
            statements.append((line, _HOST_VAR_RE.sub("?", sql)))
        for index in range(i, end + 1):
            if chars[index] != "\n":
                chars[index] = " "
        i = end + 1
    return "".join(chars), statements


def _statement_end(text: str, start: int) -> int | None:
    """Index of the semicolon ending the statement at start, skipping
    semicolons inside SQL string literals, or None when there is none."""
    i = start
    while i < len(text):
        if text[i] == "'":
            i += 1
            while i < len(text):
                if text[i] == "'":
                    if i + 1 < len(text) and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if text[i] == ";":
            return i
        i += 1
    return None


class CAnalyzer:
    languages = ("c",)

    def __init__(self) -> None:
        language = _build_language()
        if language is None:
            raise RuntimeError("tree-sitter-c is not installed or not usable")
        self._parser = tree_sitter.Parser(language)

    def analyze(self, source: SourceFile, text: str) -> FileResult:
        rel = source.rel
        module = Module(
            path=rel,
            language="c",
            name=_module_name(rel),
            lines=text.count("\n") + (0 if text.endswith("\n") or not text else 1),
        )
        result = FileResult(module=module)
        # Embedded SQL is not C: blank it for the parser and keep the
        # statements, with their real lines, to classify afterwards.
        parse_text, exec_sql = _blank_exec_sql(text)
        tree = self._parser.parse(parse_text.encode("utf-8", errors="replace"))
        root = tree.root_node
        if root.has_error:
            # tree-sitter recovers from errors; keep going but say so.
            module.parse_error = "syntax errors (partial parse)"

        module.imports = {name: name for name in sorted(self._includes(root))}
        module.functions = self._functions(root)
        self._attach_exec_sql(module.functions, exec_sql)
        result.entry_points = self._entry_points(root, rel, module.functions)
        if result.entry_points:
            result.frameworks.add(result.entry_points[0].framework)
        return result

    def _includes(self, root) -> set[str]:
        includes: set[str] = set()
        for node in _walk(root):
            if node.type != "preproc_include":
                continue
            path = _text(node.child_by_field_name("path")).strip()
            # <stdio.h> and "billing.h" both name the header inside.
            if len(path) >= 2 and path[0] in '<"' and path[-1] in '>"':
                path = path[1:-1]
            if path:
                includes.add(path)
        return includes

    def _functions(self, root) -> list[Function]:
        functions: list[Function] = []
        for node in _walk(root):
            if node.type != "function_definition":
                continue
            declarator = _function_declarator(node.child_by_field_name("declarator"))
            if declarator is None:
                continue
            name = _declarator_name(declarator)
            if not name:
                continue
            function = Function(
                qualname=name,
                line=_line(node),
                end_line=node.end_point[0] + 1,
                params=_params(declarator),
            )
            body = node.child_by_field_name("body")
            if body is not None:
                self._scan_body(body, function)
            functions.append(function)
        return functions

    def _scan_body(self, body, function: Function) -> None:
        """Walk one function body in source order, remembering what each
        string variable was assigned so a later call through it can still
        be classified, and recording calls and their side effects."""
        env: dict[str, tuple[str | None, bool]] = {}
        curl: dict[str, dict[str, str]] = {}
        for node in _walk(body):
            if node.type == "init_declarator":
                name = _declarator_name(node.child_by_field_name("declarator"))
                value = node.child_by_field_name("value")
                if name and value is not None:
                    env[name] = _template(value, env)
            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and left.type == "identifier" and right is not None:
                    env[_text(left)] = _template(right, env)
            elif node.type == "call_expression":
                call = _call_name(node)
                if not call:
                    continue
                function.call_sites.setdefault(call, _line(node))
                self._remember_format(call, node, env)
                effect = self._classify(call, node, env, curl)
                if effect is not None:
                    function.side_effects.append(effect)
        function.calls = sorted(function.call_sites)
        function.side_effects.sort(key=lambda e: (e.line, e.kind, e.call))

    def _remember_format(self, call: str, node, env: dict) -> None:
        """snprintf(buf, size, "DELETE ... %d", id) leaves a built string
        in buf; sprintf(buf, fmt, ...) and strcpy/strcat do the same."""
        args = _args(node)
        if not args or args[0].type != "identifier":
            return
        target = _text(args[0])
        if call == "snprintf" and len(args) >= 3:
            env[target] = _format_template(args[2], env)
        elif call in ("sprintf", "vsprintf") and len(args) >= 2:
            env[target] = _format_template(args[1], env)
        elif call in ("strcpy", "strncpy") and len(args) >= 2:
            env[target] = _template(args[1], env)
        elif call in ("strcat", "strncat") and len(args) >= 2:
            head, head_dynamic = env.get(target, (None, True))
            tail, tail_dynamic = _template(args[1], env)
            if head is None or tail is None:
                env[target] = (None, True)
            else:
                env[target] = (head + tail, head_dynamic or tail_dynamic)

    def _classify(self, call: str, node, env: dict, curl: dict) -> SideEffect | None:
        args = _args(node)
        line = _line(node)

        def arg_template(index: int) -> tuple[str | None, bool]:
            return _template(args[index], env) if index < len(args) else (None, True)

        if call in _DB_SQL_CALLS:
            sql, dynamic = arg_template(_DB_SQL_CALLS[call])
            return self._sql_effect(call, line, sql, dynamic)
        if call in _DB_PREPARED_CALLS:
            return SideEffect(kind="db", op="unknown", call=call, line=line,
                              detail="", verb="prepared statement")
        if call in _PROCESS_CALLS or call in ("ShellExecute", "ShellExecuteA",
                                              "ShellExecuteW", "CreateProcess",
                                              "CreateProcessA", "CreateProcessW"):
            return self._process_effect(call, node, args, env)
        if call == "curl_easy_setopt":
            self._remember_curl(args, env, curl)
            return None
        if call == "curl_easy_perform":
            handle = _text(args[0]) if args else ""
            options = curl.get(handle, {})
            method = options.get("method", "")
            op = "read" if method in ("GET", "HEAD") else "write" if method else "unknown"
            return SideEffect(kind="http_out", op=op, call=call, line=line,
                              detail=options.get("url", ""), verb=method.lower())
        if call in ("fopen", "freopen", "open"):
            mode_index = 1 if call != "open" else 1
            mode, _ = arg_template(mode_index)
            if call == "open":
                flags = _text(args[1]) if len(args) > 1 else ""
                write = any(flag in flags for flag in ("O_WRONLY", "O_RDWR", "O_CREAT",
                                                       "O_APPEND", "O_TRUNC"))
                mode = "w" if write else "r"
            path, _ = arg_template(0)
            if mode and any(flag in mode for flag in "wa+"):
                return SideEffect(kind="file", op="write", call=call, line=line,
                                  detail=path or "", verb=call)
            return None
        if call in _FILE_WRITE_CALLS:
            path, _ = arg_template(0)
            verb = "delete" if call in _FILE_DELETE_CALLS else call
            return SideEffect(kind="file", op="write", call=call, line=line,
                              detail=path or "", verb=verb)
        return None

    def _sql_effect(self, call: str, line: int, sql: str | None,
                    dynamic: bool) -> SideEffect:
        parsed = sql_effect(sql) if sql else None
        if parsed is None:
            verb = "dynamic sql" + INTERPOLATED_SQL_SUFFIX if dynamic else "dynamic sql"
            return SideEffect(kind="db", op="unknown", call=call, line=line,
                              detail="", verb=verb)
        op, detail, verb = parsed
        if dynamic:
            verb += INTERPOLATED_SQL_SUFFIX
        return SideEffect(kind="db", op=op, call=call, line=line,
                          detail=detail, verb=verb)

    def _process_effect(self, call: str, node, args: list, env: dict) -> SideEffect:
        # A pipe to sendmail sends email; it is not a general process run.
        if call in ("popen", "_popen", "_wpopen") and args:
            command, dynamic = _template(args[0], env)
            if command and "sendmail" in command:
                return SideEffect(kind="email", op="write", call=call, line=_line(node),
                                  detail=command.strip(), verb=call)
        if call in _PROCESS_LIST_CALLS:
            parts, dynamic = [], False
            for arg in args:
                if arg.type == "null":
                    break
                text, part_dynamic = _template(arg, env)
                parts.append(text if text is not None else "?")
                dynamic = dynamic or part_dynamic or text is None
            command = " ".join(parts) if parts else None
        elif call.startswith("ShellExecute"):
            command, dynamic = (None, True)
            for index in (2, 1):
                if index < len(args):
                    command, dynamic = _template(args[index], env)
                    if command is not None:
                        break
        elif call.startswith("CreateProcess"):
            command, dynamic = (None, True)
            for index in (1, 0):
                if index < len(args):
                    command, dynamic = _template(args[index], env)
                    if command is not None:
                        break
        else:
            index = _PROCESS_CALLS.get(call, 0)
            command, dynamic = (_template(args[index], env) if index < len(args)
                                else (None, True))
        verb = "dynamic" if dynamic or command is None else call
        return SideEffect(kind="process", op="write", call=call, line=_line(node),
                          detail=(command or "").strip(), verb=verb)

    def _remember_curl(self, args: list, env: dict, curl: dict) -> None:
        if len(args) < 3:
            return
        handle = _text(args[0])
        option = _text(args[1])
        options = curl.setdefault(handle, {})
        if option == "CURLOPT_URL":
            url, _ = _template(args[2], env)
            if url:
                options["url"] = url
        elif option == "CURLOPT_CUSTOMREQUEST":
            method, _ = _template(args[2], env)
            if method:
                options["method"] = method.upper()
        elif option in ("CURLOPT_POST", "CURLOPT_POSTFIELDS"):
            options.setdefault("method", "POST")
        elif option == "CURLOPT_HTTPGET":
            options.setdefault("method", "GET")
        elif option in ("CURLOPT_PUT", "CURLOPT_UPLOAD"):
            options.setdefault("method", "PUT")

    def _attach_exec_sql(self, functions: list[Function],
                         statements: list[tuple[int, str]]) -> None:
        for line, sql in statements:
            verb = sql.split(None, 1)[0].upper() if sql.split() else ""
            if verb in _EXEC_SQL_NO_EFFECT:
                continue
            owner = next((f for f in functions if f.line <= line <= f.end_line), None)
            if owner is None:
                continue
            if verb in ("COMMIT", "ROLLBACK"):
                effect = SideEffect(kind="db", op="write", call="EXEC SQL",
                                    line=line, detail="", verb=verb.lower())
            else:
                effect = self._sql_effect("EXEC SQL", line, sql, dynamic=False)
            owner.side_effects.append(effect)
            owner.side_effects.sort(key=lambda e: (e.line, e.kind, e.call))

    # -- entry points -----------------------------------------------------

    def _entry_points(self, root, rel: str, functions: list[Function]) -> list[EntryPoint]:
        main = next((f for f in functions if f.qualname == "main"), None)
        if main is None:
            return []
        env_vars = self._cgi_env_vars(root)
        under_cgi_bin = "cgi-bin" in rel.split("/")[:-1]
        if env_vars or under_cgi_bin:
            return self._cgi_entry(root, rel, main, env_vars)
        if {"socket", "bind", "listen", "accept"} <= set(main.calls):
            return [EntryPoint(kind="cli_command", framework="daemon",
                               handler=f"{rel}::main", file=rel, line=main.line,
                               name=f"daemon {_module_name(rel)}")]
        return []

    def _cgi_env_vars(self, root) -> set[str]:
        found: set[str] = set()
        for node in _walk(root):
            if node.type != "call_expression" or _call_name(node) != "getenv":
                continue
            args = _args(node)
            if args:
                name = _string_literal(args[0])
                if name in _CGI_ENV_VARS:
                    found.add(name)
        return found

    def _cgi_entry(self, root, rel: str, main: Function,
                   env_vars: set[str]) -> list[EntryPoint]:
        path = "/" + _module_name(rel).lstrip("/")
        methods = self._request_methods(root)
        main.http_methods = sorted(methods)
        main.method_branches = self._method_branches(root)
        params = self._cgi_params(root, env_vars)
        if params:
            # The pipeline takes a route's inputs from its handler
            # function, so the request fields main() reads live there
            # rather than argc/argv, which are plumbing.
            main.params = params
        # No visible method comparison: the route is not read-only by
        # default, so it carries no method rather than a guessed GET.
        entries = []
        for method in sorted(methods) or [None]:
            name = f"{method} {path}" if method else path
            entries.append(EntryPoint(kind="http_route", framework="cgi",
                                      handler=f"{rel}::main", file=rel, line=main.line,
                                      name=name, method=method, path=path,
                                      params=params))
        return entries

    def _method_branches(self, root) -> list[MethodBranch]:
        """Line ranges that only run for one HTTP method:
        `if (strcmp(method, "DELETE") == 0) { ... }`, so a GET flow does
        not inherit the DELETE branch's writes."""
        branches: list[MethodBranch] = []
        for node in _walk(root):
            if node.type != "if_statement":
                continue
            condition = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            if condition is None or consequence is None:
                continue
            for method in self._request_methods(condition):
                branches.append(MethodBranch(method=method, start=_line(consequence),
                                             end=consequence.end_point[0] + 1))
        return branches

    def _request_methods(self, root) -> set[str]:
        """HTTP methods main() visibly compares REQUEST_METHOD against,
        directly or through the variable it was stored in."""
        method_vars: set[str] = set()
        for node in _walk(root):
            value = None
            name = ""
            if node.type == "init_declarator":
                name = _declarator_name(node.child_by_field_name("declarator"))
                value = node.child_by_field_name("value")
            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                name = _text(left) if left is not None and left.type == "identifier" else ""
                value = node.child_by_field_name("right")
            if name and value is not None and self._is_getenv(value, "REQUEST_METHOD"):
                method_vars.add(name)

        methods: set[str] = set()
        for node in _walk(root):
            if node.type != "call_expression":
                continue
            if _call_name(node) not in ("strcmp", "strncmp", "strcasecmp", "strncasecmp"):
                continue
            args = _args(node)
            if len(args) < 2:
                continue
            for subject, other in ((args[0], args[1]), (args[1], args[0])):
                literal = _string_literal(other)
                if literal is None or literal.upper() not in _HTTP_METHODS:
                    continue
                if _text(subject) in method_vars or self._is_getenv(subject, "REQUEST_METHOD"):
                    methods.add(literal.upper())
        return methods

    def _is_getenv(self, node, name: str) -> bool:
        if node is None or node.type != "call_expression" or _call_name(node) != "getenv":
            return False
        args = _args(node)
        return bool(args) and _string_literal(args[0]) == name

    def _cgi_params(self, root, env_vars: set[str]) -> list[Param]:
        location = None
        if "QUERY_STRING" in env_vars:
            location = "query"
        elif env_vars & {"CONTENT_LENGTH", "CONTENT_TYPE"}:
            location = "form"
        params: dict[str, Param] = {}
        for node in _walk(root):
            if node.type != "call_expression":
                continue
            call = _call_name(node)
            args = _args(node)
            if not args:
                continue
            if call in _CGI_FORM_CALLS:
                name = _string_literal(args[0])
                if name:
                    params.setdefault(name, Param(name=name, required=False,
                                                  location="form"))
            elif call in ("strstr", "strcasestr") and len(args) >= 2:
                literal = _string_literal(args[1])
                if literal:
                    for match in _PARAM_IN_LITERAL_RE.finditer(literal):
                        name = match.group(1)
                        params.setdefault(name, Param(name=name, required=False,
                                                      location=location))
        return [params[name] for name in sorted(params)]
