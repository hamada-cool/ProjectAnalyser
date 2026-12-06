"""Bounded same-file taint checks for Python, JavaScript, and TypeScript."""

import ast
from collections.abc import Callable
from pathlib import Path

from projectanalyser.analyzers.base import BaseAnalyzer
from projectanalyser.analyzers.parse_service import ParseResult, get_parse_service
from projectanalyser.analyzers.tree_sitter_support import (
    EXTENSION_LANGUAGES,
    MAX_SOURCE_FILE_BYTES,
    is_language_selected,
    node_text,
    walk_named,
)
from projectanalyser.core.discovery import discover_files
from projectanalyser.findings.models import Finding, Severity

TREE_FUNCTION_NODES = {
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
}
SOURCE_PATHS = (
    "request.args",
    "request.form",
    "request.values",
    "request.json",
    "request.data",
    "request.get_json",
    "request.get_data",
    "request.GET",
    "request.POST",
    "request.body",
    "req.query",
    "req.params",
    "req.body",
    "ctx.query",
    "ctx.request.body",
)
RULES = {
    "sql": ("SEC-SQL-001", "CWE-89", "A03:2021 - Injection"),
    "xss": ("SEC-XSS-001", "CWE-79", "A03:2021 - Injection"),
    "ssrf": ("SEC-SSRF-001", "CWE-918", "A10:2021 - Server-Side Request Forgery"),
    "path": ("SEC-PATH-001", "CWE-22", "A01:2021 - Broken Access Control"),
    "command": ("SEC-CMD-001", "CWE-78", "A03:2021 - Injection"),
}
RECOMMENDATIONS = {
    "sql": "Use parameterized queries and pass untrusted values separately from SQL text.",
    "xss": "Apply context-aware output encoding or a trusted HTML sanitizer before rendering.",
    "ssrf": "Validate destinations against an allow-list and block private or metadata networks.",
    "path": "Resolve paths and enforce that the result remains beneath an approved base directory.",
    "command": "Avoid shell command construction; use a fixed executable and argument list.",
}
TITLES = {
    "sql": "Potential SQL Injection via Untrusted Data",
    "xss": "Potential Cross-Site Scripting via Untrusted Data",
    "ssrf": "Potential Server-Side Request Forgery via Untrusted Data",
    "path": "Potential Path Traversal via Untrusted Data",
    "command": "Potential Command Injection via Untrusted Data",
}


class TaintAnalyzer(BaseAnalyzer):
    """Find selected untrusted flows within one file and direct helper calls."""

    name = "Same-file Taint Analyzer"
    aliases = ("Intraprocedural Taint Analyzer",)
    category = "security"
    supported_languages = ("Python", "JavaScript", "TypeScript")

    def analyze(self, project_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        project_path = project_path.resolve()
        parse_service = get_parse_service(project_path)

        for file_path in discover_files(project_path):
            language = EXTENSION_LANGUAGES.get(file_path.suffix.lower())
            if language not in self.supported_languages or not is_language_selected(language):
                continue
            try:
                if language == "Python" and file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                    continue
            except OSError:
                continue
            parsed = parse_service.parse_file(file_path, language)
            findings.extend(self.analyze_parse_result(parsed))

        return findings

    def analyze_parse_result(self, parsed: ParseResult) -> list[Finding]:
        if (
            parsed.language not in self.supported_languages
            or not is_language_selected(parsed.language)
            or parsed.status != "parsed"
            or parsed.tree is None
            or parsed.file_size > MAX_SOURCE_FILE_BYTES
        ):
            return []
        if parsed.language == "Python":
            if not isinstance(parsed.tree, ast.Module):
                return []
            return self._analyze_python(parsed.tree, parsed.relative_path)
        return self._analyze_tree(
            parsed.tree.root_node,
            parsed.source,
            parsed.relative_path,
        )

    def _analyze_python(self, tree: ast.Module, file: str) -> list[Finding]:
        functions = {
            statement.name: statement
            for statement in tree.body
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        duplicate_names = {
            statement.name
            for statement in tree.body
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
            and sum(
                isinstance(candidate, (ast.FunctionDef, ast.AsyncFunctionDef))
                and candidate.name == statement.name
                for candidate in tree.body
            ) > 1
        }
        for name in duplicate_names:
            functions.pop(name, None)

        function_parameters = {
            name: (
                [argument.arg for argument in (*function.args.posonlyargs, *function.args.args)],
                {
                    argument.arg
                    for argument in (
                        *function.args.posonlyargs,
                        *function.args.args,
                        *function.args.kwonlyargs,
                    )
                },
                function.args.vararg.arg if function.args.vararg else None,
                function.args.kwarg.arg if function.args.kwarg else None,
            )
            for name, function in functions.items()
        }
        incoming_tainted: dict[str, set[str]] = {
            name: set() for name in functions
        }
        module_statements = [
            statement
            for statement in tree.body
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        final_findings: list[Finding] = []

        def analyze_scope(
            statements: list[ast.stmt],
            inherited: set[str] | None = None,
            on_tainted_call: Callable[[ast.Call, set[str]], None] | None = None,
        ) -> set[str]:
            tainted = set(inherited or ())
            for statement in statements:
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    analyze_scope(statement.body, on_tainted_call=on_tainted_call)
                    continue
                if isinstance(statement, ast.ClassDef):
                    analyze_scope(statement.body, on_tainted_call=on_tainted_call)
                    continue
                self._process_python_statement(
                    statement,
                    tainted,
                    final_findings,
                    file,
                    analyze_scope,
                    on_tainted_call,
                )
            return tainted

        for _ in range(max(1, len(functions) + 1)):
            findings: list[Finding] = []
            discovered: dict[str, set[str]] = {
                name: set() for name in functions
            }

            def observe_call(
                node: ast.Call,
                tainted: set[str],
                targets: dict[str, set[str]] = discovered,
            ) -> None:
                if not isinstance(node.func, ast.Name):
                    return
                target = node.func.id
                parameter_info = function_parameters.get(target)
                if parameter_info is None:
                    return
                positional, keyword_names, vararg, kwargs = parameter_info
                if not any(isinstance(argument, ast.Starred) for argument in node.args):
                    for index, argument in enumerate(node.args):
                        if not self._python_is_tainted(argument, tainted):
                            continue
                        if index < len(positional):
                            targets[target].add(positional[index])
                        elif vararg is not None:
                            targets[target].add(vararg)
                for keyword in node.keywords:
                    if not self._python_is_tainted(keyword.value, tainted):
                        continue
                    if keyword.arg in keyword_names:
                        targets[target].add(keyword.arg)
                    elif kwargs is not None:
                        targets[target].add(kwargs)

            final_findings = findings
            global_tainted = analyze_scope(
                module_statements,
                on_tainted_call=observe_call,
            )
            for name, function in functions.items():
                initial = global_tainted | incoming_tainted[name]
                analyze_scope(
                    function.body,
                    initial,
                    observe_call,
                )
            final_findings = findings

            changed = False
            for name, parameters in discovered.items():
                new_parameters = parameters - incoming_tainted[name]
                if new_parameters:
                    incoming_tainted[name].update(new_parameters)
                    changed = True
            if not changed:
                break

        # A file may reach the same sink on multiple fixed-point passes.
        unique: dict[tuple[str, str, int | None, int | None], Finding] = {}
        for finding in final_findings:
            key = (finding.rule_id, finding.file, finding.line, finding.column)
            unique.setdefault(key, finding)
        return list(unique.values())

    def _process_python_statement(
        self,
        statement: ast.stmt,
        tainted: set[str],
        findings: list[Finding],
        file: str,
        analyze_scope,
        on_tainted_call: Callable[[ast.Call, set[str]], None] | None,
    ) -> None:
        if isinstance(statement, ast.If):
            self._scan_python_calls(
                statement.test, tainted, findings, file, on_tainted_call
            )
            left = set(tainted)
            right = set(tainted)
            analyze_scope(statement.body, left, on_tainted_call)
            analyze_scope(statement.orelse, right, on_tainted_call)
            tainted.update(left | right)
            return
        if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            self._scan_python_calls(
                statement.iter
                if isinstance(statement, (ast.For, ast.AsyncFor))
                else statement.test,
                tainted,
                findings,
                file,
                on_tainted_call,
            )
            branch = set(tainted)
            analyze_scope(statement.body, branch, on_tainted_call)
            analyze_scope(statement.orelse, branch, on_tainted_call)
            tainted.update(branch)
            if isinstance(statement, (ast.For, ast.AsyncFor)) and self._python_is_tainted(statement.iter, tainted):
                tainted.update(self._python_target_names(statement.target))
            return
        if isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                self._scan_python_calls(
                    item.context_expr, tainted, findings, file, on_tainted_call
                )
                if item.optional_vars is not None and self._python_is_tainted(item.context_expr, tainted):
                    tainted.update(self._python_target_names(item.optional_vars))
            analyze_scope(statement.body, tainted, on_tainted_call)
            return
        if isinstance(statement, ast.Try):
            branches = [set(tainted) for _ in statement.handlers]
            branches.append(set(tainted))
            for handler, branch in zip(statement.handlers, branches):
                analyze_scope(handler.body, branch, on_tainted_call)
            analyze_scope(statement.body, branches[-1], on_tainted_call)
            analyze_scope(statement.orelse, branches[-1], on_tainted_call)
            tainted.update(set.union(*branches) if branches else set())
            analyze_scope(statement.finalbody, tainted, on_tainted_call)
            return
        if isinstance(statement, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            value = statement.value
            self._scan_python_calls(
                value, tainted, findings, file, on_tainted_call
            )
            is_tainted = self._python_is_tainted(value, tainted)
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                names = self._python_target_names(target)
                if is_tainted:
                    tainted.update(names)
                else:
                    tainted.difference_update(names)
            return
        if isinstance(statement, ast.AugAssign):
            self._scan_python_calls(
                statement.value, tainted, findings, file, on_tainted_call
            )
            if self._python_is_tainted(statement.value, tainted) or self._python_is_tainted(statement.target, tainted):
                tainted.update(self._python_target_names(statement.target))
            return
        if isinstance(statement, (ast.Expr, ast.Return, ast.Raise, ast.Assert)):
            self._scan_python_calls(
                statement, tainted, findings, file, on_tainted_call
            )
            return
        expression = getattr(statement, "value", None)
        if expression is not None:
            self._scan_python_calls(
                expression, tainted, findings, file, on_tainted_call
            )

    def _scan_python_calls(
        self,
        expression: ast.AST,
        tainted: set[str],
        findings: list[Finding],
        file: str,
        on_tainted_call: Callable[[ast.Call, set[str]], None] | None = None,
    ) -> None:
        for node in ast.walk(expression):
            if isinstance(node, ast.Call):
                if on_tainted_call is not None:
                    on_tainted_call(node, tainted)
                kind = self._python_sink(node, tainted)
                if kind:
                    findings.append(self._finding(kind, file, node.lineno, node.col_offset + 1))

    @classmethod
    def _python_sink(cls, node: ast.Call, tainted: set[str]) -> str | None:
        name = cls._python_call_name(node)
        args = list(node.args)
        keywords = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg}
        first = args[0] if args else keywords.get("url") or keywords.get("command")
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "open", "read_text", "read_bytes", "write_text", "unlink"
        }:
            receiver = node.func.value
            if cls._python_is_tainted(
                receiver,
                tainted,
                {"werkzeug.utils.safe_join", "secure_filename"},
            ):
                return "path"
        if first is None:
            return None

        if name.endswith((".execute", ".executemany", ".raw")) and cls._python_is_tainted(first, tainted):
            return "sql"
        if name in {"os.system", "os.popen"} and cls._python_is_tainted(first, tainted, {"shlex.quote"}):
            return "command"
        if name.startswith("subprocess.") and keywords.get("shell") is not None:
            shell_enabled = isinstance(keywords["shell"], ast.Constant) and keywords["shell"].value is True
            if shell_enabled and cls._python_is_tainted(first, tainted, {"shlex.quote"}):
                return "command"
        if name in {
            "requests.get", "requests.post", "requests.put", "requests.patch",
            "requests.delete", "requests.request", "httpx.get", "httpx.post",
            "httpx.put", "httpx.patch", "httpx.delete", "httpx.request",
            "urllib.request.urlopen", "urlopen",
        } and cls._python_is_tainted(first, tainted):
            return "ssrf"
        if name in {"open", "io.open", "os.open"} and cls._python_is_tainted(first, tainted, {"werkzeug.utils.safe_join"}):
            return "path"
        if (
            name in {
                "render_template_string",
                "mark_safe",
                "django.utils.safestring.mark_safe",
                "Markup",
                "HttpResponse",
            }
            and cls._python_is_tainted(first, tainted, {"html.escape", "bleach.clean"})
        ):
            return "xss"
        return None

    @classmethod
    def _python_is_tainted(
        cls,
        expression: ast.AST,
        tainted: set[str],
        sanitizers: set[str] | None = None,
    ) -> bool:
        if isinstance(expression, ast.Call) and cls._python_call_name(expression) in (sanitizers or set()):
            return False
        if cls._python_source(expression):
            return True
        return any(
            isinstance(node, ast.Name) and node.id in tainted
            or isinstance(node, ast.Call) and cls._python_source_call(node)
            or isinstance(node, ast.Attribute) and cls._python_source(node)
            for node in ast.walk(expression)
        )

    @staticmethod
    def _python_source(expression: ast.AST) -> bool:
        if not isinstance(expression, ast.Attribute):
            return False
        parts: list[str] = []
        current: ast.AST = expression
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        path = ".".join(reversed(parts))
        return any(path == prefix or path.startswith(prefix + ".") for prefix in SOURCE_PATHS)

    @classmethod
    def _python_source_call(cls, node: ast.Call) -> bool:
        return cls._python_call_name(node) in {"input", "request.get_json", "request.get_data"}

    @staticmethod
    def _python_call_name(node: ast.Call) -> str:
        current = node.func
        parts: list[str] = []
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        return ".".join(reversed(parts))

    @staticmethod
    def _python_target_names(target: ast.AST) -> set[str]:
        return {node.id for node in ast.walk(target) if isinstance(node, ast.Name)}

    def _analyze_tree(self, root, source: bytes, file: str) -> list[Finding]:
        scopes = [root]
        functions = [
            node
            for node in walk_named(root)
            if node.type in TREE_FUNCTION_NODES
        ]
        scopes.extend(functions)
        definitions = {}
        duplicate_names = set()
        for node in functions:
            signature = self._tree_top_level_function(node, root, source)
            if signature is None:
                continue
            name, parameters = signature
            if name in definitions:
                duplicate_names.add(name)
            else:
                definitions[name] = parameters
        for name in duplicate_names:
            definitions.pop(name, None)

        incoming_tainted = {name: set() for name in definitions}
        final_findings: list[Finding] = []
        for _ in range(max(1, len(definitions) + 1)):
            findings: list[Finding] = []
            discovered = {name: set() for name in definitions}
            for scope in scopes:
                function_signature = self._tree_top_level_function(
                    scope, root, source
                )
                function_name = (
                    function_signature[0]
                    if function_signature is not None
                    and function_signature[0] in definitions
                    else None
                )
                tainted = (
                    set(incoming_tainted[function_name])
                    if function_name is not None
                    else set()
                )
                for node in self._walk_tree_scope(scope):
                    if node.type in {"variable_declarator", "assignment_expression"}:
                        name_node = (
                            node.child_by_field_name("name")
                            or node.child_by_field_name("left")
                        )
                        value_node = (
                            node.child_by_field_name("value")
                            or node.child_by_field_name("right")
                        )
                        name = self._tree_identifier(name_node, source)
                        if name and value_node is not None:
                            if self._tree_is_tainted(value_node, source, tainted):
                                tainted.add(name)
                            else:
                                tainted.discard(name)
                    if node.type == "call_expression":
                        self._observe_tree_call(
                            node,
                            source,
                            tainted,
                            definitions,
                            discovered,
                        )
                        kind = self._tree_sink(node, source, tainted)
                        if kind:
                            findings.append(
                                self._finding(
                                    kind,
                                    file,
                                    node.start_point.row + 1,
                                    node.start_point.column + 1,
                                )
                            )
                    if node.type == "assignment_expression":
                        left = node.child_by_field_name("left")
                        right = node.child_by_field_name("right")
                        if (
                            self._tree_member_name(left, source) == "innerHTML"
                            and right is not None
                            and self._tree_is_tainted(
                                right,
                                source,
                                tainted,
                                {"escapeHtml", "sanitizeHtml"},
                            )
                        ):
                            findings.append(
                                self._finding(
                                    "xss",
                                    file,
                                    node.start_point.row + 1,
                                    node.start_point.column + 1,
                                )
                            )

            final_findings = findings
            changed = False
            for name, parameters in discovered.items():
                new_parameters = parameters - incoming_tainted[name]
                if new_parameters:
                    incoming_tainted[name].update(new_parameters)
                    changed = True
            if not changed:
                break

        unique: dict[tuple[str, str, int | None, int | None], Finding] = {}
        for finding in final_findings:
            unique.setdefault(
                (finding.rule_id, finding.file, finding.line, finding.column),
                finding,
            )
        return list(unique.values())

    @classmethod
    def _observe_tree_call(
        cls,
        node,
        source: bytes,
        tainted: set[str],
        definitions: dict[str, list[str]],
        discovered: dict[str, set[str]],
    ) -> None:
        callee = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if (
            callee is None
            or callee.type != "identifier"
            or arguments is None
        ):
            return
        target = node_text(callee, source)
        parameters = definitions.get(target)
        if parameters is None:
            return
        argument_nodes = list(arguments.named_children)
        if any(argument.type == "spread_element" for argument in argument_nodes):
            return
        for index, argument in enumerate(argument_nodes):
            if index < len(parameters) and cls._tree_is_tainted(
                argument, source, tainted
            ):
                discovered[target].add(parameters[index])

    @staticmethod
    def _tree_top_level_function(node, root, source: bytes):
        if node is root:
            return None
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            parameters_node = node.child_by_field_name("parameters")
            if node.parent != root or name_node is None:
                return None
        elif node.type in {"arrow_function", "function_expression"}:
            declaration = node.parent
            if declaration is None or declaration.type not in {
                "variable_declarator",
                "assignment_expression",
            }:
                return None
            name_node = (
                declaration.child_by_field_name("name")
                or declaration.child_by_field_name("left")
            )
            parent = declaration.parent
            if (
                name_node is None
                or parent is None
                or parent.parent != root
            ):
                return None
            parameters_node = (
                node.child_by_field_name("parameters")
                or node.child_by_field_name("parameter")
            )
        else:
            return None
        name = node_text(name_node, source)
        if name_node.type != "identifier" or not name:
            return None

        parameters = []
        if parameters_node is not None:
            if parameters_node.type == "identifier":
                return name, [node_text(parameters_node, source)]
            for parameter in parameters_node.named_children:
                candidate = parameter
                if parameter.type in {
                    "required_parameter",
                    "optional_parameter",
                    "assignment_pattern",
                    "rest_pattern",
                }:
                    candidate = (
                        parameter.child_by_field_name("pattern")
                        or parameter.child_by_field_name("left")
                        or next(iter(parameter.named_children), None)
                    )
                if candidate is not None and candidate.type == "identifier":
                    parameters.append(node_text(candidate, source))
                else:
                    parameters.append("")
        return name, parameters


    @staticmethod
    def _walk_tree_scope(scope):
        stack = [scope]
        while stack:
            node = stack.pop()
            yield node
            children = [
                child
                for child in node.named_children
                if child is node or child.type not in TREE_FUNCTION_NODES
            ]
            stack.extend(reversed(children))

    @classmethod
    def _tree_is_tainted(
        cls,
        node,
        source: bytes,
        tainted: set[str],
        sanitizers: set[str] | None = None,
    ) -> bool:
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            if callee is not None and cls._tree_callee_name(callee, source) in (sanitizers or set()):
                return False
        if cls._tree_source(node, source):
            return True
        return any(
            child.type == "identifier" and node_text(child, source) in tainted
            or cls._tree_source(child, source)
            for child in walk_named(node)
        )

    @staticmethod
    def _tree_source(node, source: bytes) -> bool:
        if node.type not in {"member_expression", "optional_member_expression"}:
            return False
        path = node_text(node, source).replace(" ", "")
        return any(path == prefix or path.startswith(prefix + ".") for prefix in SOURCE_PATHS)

    @staticmethod
    def _tree_identifier(node, source: bytes) -> str:
        if node is None or node.type != "identifier":
            return ""
        return node_text(node, source)

    @staticmethod
    def _tree_member_name(node, source: bytes) -> str:
        if node is None or node.type not in {"member_expression", "optional_member_expression"}:
            return ""
        property_node = node.child_by_field_name("property")
        return node_text(property_node, source) if property_node is not None else ""

    @classmethod
    def _tree_sink(cls, node, source: bytes, tainted: set[str]) -> str | None:
        callee = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if callee is None or arguments is None:
            return None
        name = cls._tree_callee_name(callee, source)
        full_name = node_text(callee, source)
        args = list(arguments.named_children)
        if not args:
            return None
        first = args[0]
        if name in {"query", "execute", "raw"} and cls._tree_is_tainted(first, source, tainted):
            return "sql"
        if name in {"send", "end", "write"} and cls._tree_is_tainted(first, source, tainted, {"escapeHtml", "sanitizeHtml"}):
            return "xss"
        if (
            name in {"fetch", "request", "urlopen"}
            or name in {"get", "post", "put", "patch", "delete"}
            and full_name.startswith(("axios.", "http.", "https."))
        ) and cls._tree_is_tainted(first, source, tainted):
            return "ssrf"
        if name in {
            "readFile",
            "readFileSync",
            "writeFile",
            "writeFileSync",
            "createReadStream",
            "createWriteStream",
            "open",
            "openSync",
            "sendFile",
        } and cls._tree_is_tainted(first, source, tainted, {"safeJoin"}):
            return "path"
        if name in {"exec", "execSync"} and cls._tree_is_tainted(first, source, tainted, {"shellQuote"}):
            return "command"
        return None

    @staticmethod
    def _tree_callee_name(callee, source: bytes) -> str:
        identifiers = [
            node
            for node in walk_named(callee)
            if node.type in {"identifier", "property_identifier"}
        ]
        return node_text(identifiers[-1], source) if identifiers else node_text(callee, source)

    @classmethod
    def _finding(cls, kind: str, file: str, line: int, column: int) -> Finding:
        rule_id, cwe, owasp = RULES[kind]
        return Finding(
            rule_id=rule_id,
            title=TITLES[kind],
            category="security",
            severity=Severity.HIGH,
            confidence="medium",
            file=file,
            line=line,
            column=column,
            description=(
                "A supported untrusted input source is traced to a sensitive sink "
                "within a function. Direct calls to unique top-level Python, "
                "JavaScript, or TypeScript helpers are followed within the same "
                "file; cross-file, indirect, aliased, and return-value flows are "
                "not analyzed."
            ),
            recommendation=RECOMMENDATIONS[kind],
            source=cls.name,
            evidence="<untrusted source-to-sink flow; source text omitted>",
            cwe=cwe,
            owasp=owasp,
        )
