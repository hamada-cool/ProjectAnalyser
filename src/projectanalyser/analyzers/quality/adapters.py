"""Adapters that normalize language-specific syntax trees for quality rules."""

import ast
from dataclasses import dataclass
from typing import Protocol

from projectanalyser.analyzers.parse_service import ParseResult
from projectanalyser.analyzers.tree_sitter_support import node_text, walk_named

FUNCTION_NODES = {
    "Python": {"function_definition"},
    "JavaScript": {"function_declaration", "method_definition", "arrow_function"},
    "TypeScript": {"function_declaration", "method_definition", "arrow_function"},
    "Java": {"method_declaration", "constructor_declaration"},
    "PHP": {"function_definition", "method_declaration"},
    "Go": {"function_declaration", "method_declaration"},
    "C": {"function_definition"},
    "C++": {"function_definition"},
    "C#": {"method_declaration", "local_function_statement", "constructor_declaration"},
    "Rust": {"function_item"},
    "Ruby": {"method", "singleton_method"},
    "Kotlin": {"function_declaration"},
    "Swift": {"function_declaration"},
    "Dart": {"function_signature", "method_signature"},
}
CLASS_NODES = {
    "Python": {"class_definition"},
    "JavaScript": {"class_declaration"},
    "TypeScript": {"class_declaration", "abstract_class_declaration"},
    "Java": {"class_declaration", "interface_declaration", "enum_declaration"},
    "PHP": {"class_declaration", "interface_declaration", "trait_declaration"},
    "Go": {"type_declaration"},
    "C": {"struct_specifier", "union_specifier"},
    "C++": {"class_specifier", "struct_specifier", "union_specifier"},
    "C#": {"class_declaration", "struct_declaration", "interface_declaration"},
    "Rust": {"struct_item", "enum_item", "trait_item"},
    "Ruby": {"class", "module"},
    "Kotlin": {"class_declaration", "object_declaration"},
    "Swift": {"class_declaration", "protocol_declaration"},
    "Dart": {"class_definition", "enum_declaration", "mixin_declaration"},
}
CALL_NODES = {
    "Python": {"call"},
    "JavaScript": {"call_expression", "new_expression"},
    "TypeScript": {"call_expression", "new_expression"},
    "Java": {"method_invocation", "object_creation_expression"},
    "PHP": {"function_call_expression", "member_call_expression", "scoped_call_expression"},
    "Go": {"call_expression"},
    "C": {"call_expression"},
    "C++": {"call_expression"},
    "C#": {"invocation_expression", "object_creation_expression"},
    "Rust": {"call_expression"},
    "Ruby": {"call"},
    "Kotlin": {"call_expression"},
    "Swift": {"call_expression"},
    "Dart": {"selector"},
}
BRANCH_NODES = {
    "if_statement", "if_expression", "for_statement", "for_expression",
    "while_statement", "while_expression", "switch_statement", "switch_expression",
    "catch_clause", "conditional_expression", "match_expression", "case_clause",
    "if", "unless", "for", "while", "until", "case", "when",
}
PARAMETER_NODES = {
    "formal_parameters", "formal_parameter_list", "function_value_parameters",
    "parameters", "parameter_list", "value_parameters", "lambda_parameters",
    "method_parameters", "function_parameters",
}
IDENTIFIER_NODES = {
    "identifier", "simple_identifier", "type_identifier", "property_identifier",
    "field_identifier", "name", "constant", "simple_name",
}
PARAMETER_BLOCK_NODES = {
    "block", "block_statement", "compound_statement", "function_body",
    "statement_block", "body_statement",
}


@dataclass(frozen=True)
class FunctionInfo:
    name: str
    start_line: int
    end_line: int
    start_column: int
    parameter_count: int | None
    branch_count: int
    nesting_depth: int
    nesting_line: int

    @property
    def line_count(self) -> int:
        return self.end_line - self.start_line + 1


@dataclass(frozen=True)
class ClassInfo:
    name: str
    start_line: int
    end_line: int
    method_count: int | None


@dataclass(frozen=True)
class CallInfo:
    name: str
    line: int
    column: int
    argument_count: int | None


@dataclass(frozen=True)
class ProgramInfo:
    language: str
    functions: tuple[FunctionInfo, ...]
    classes: tuple[ClassInfo, ...]
    calls: tuple[CallInfo, ...]


class LanguageAdapter(Protocol):
    language: str

    def extract(self, result: ParseResult) -> ProgramInfo:
        """Return normalized declarations and calls from a parsed source."""


class AdapterRegistry:
    """Map detected languages to independent syntax-tree adapters."""

    def __init__(self) -> None:
        self._adapters: dict[str, LanguageAdapter] = {}

    def register(self, adapter: LanguageAdapter) -> None:
        if adapter.language in self._adapters:
            raise ValueError(f"An adapter for {adapter.language} is already registered.")
        self._adapters[adapter.language] = adapter

    def get(self, language: str) -> LanguageAdapter:
        try:
            return self._adapters[language]
        except KeyError as error:
            raise ValueError(f"No quality adapter is configured for {language}.") from error

    @property
    def languages(self) -> tuple[str, ...]:
        return tuple(self._adapters)


class PythonAstAdapter:
    language = "Python"

    def extract(self, result: ParseResult) -> ProgramInfo:
        if not isinstance(result.tree, ast.Module):
            return ProgramInfo(self.language, (), (), ())
        tree = result.tree
        functions = tuple(
            self._function_info(node)
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
        classes = tuple(
            ClassInfo(
                name=node.name,
                start_line=node.lineno,
                end_line=node.end_lineno or node.lineno,
                method_count=sum(
                    isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                    for item in node.body
                ),
            )
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef)
        )
        calls = tuple(
            CallInfo(
                name=self._call_name(node),
                line=node.lineno,
                column=node.col_offset + 1,
                argument_count=len(node.args) + len(node.keywords),
            )
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        )
        return ProgramInfo(self.language, functions, classes, calls)

    @classmethod
    def _function_info(cls, node: ast.FunctionDef | ast.AsyncFunctionDef) -> FunctionInfo:
        positional_count = len(node.args.posonlyargs) + len(node.args.args)
        branches = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)
        nested_scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        count = 0
        maximum_depth = 0
        nesting_line = node.lineno
        stack = [(child, 0) for child in node.body]
        while stack:
            child, depth = stack.pop()
            if isinstance(child, nested_scopes):
                continue
            current_depth = depth + 1 if isinstance(child, branches) else depth
            count += isinstance(child, branches)
            if current_depth > maximum_depth:
                maximum_depth = current_depth
                nesting_line = child.lineno
            stack.extend((descendant, current_depth) for descendant in ast.iter_child_nodes(child))
        return FunctionInfo(
            name=node.name,
            start_line=node.lineno,
            end_line=node.end_lineno or node.lineno,
            start_column=node.col_offset + 1,
            parameter_count=positional_count,
            branch_count=count,
            nesting_depth=maximum_depth,
            nesting_line=nesting_line,
        )

    @classmethod
    def _call_name(cls, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        parts = []
        current = node.func
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        return ".".join(reversed(parts)) or "<dynamic>"


class TreeSitterLanguageAdapter:
    """Normalize one language's Tree-sitter grammar nodes."""

    def __init__(self, language: str) -> None:
        self.language = language

    def extract(self, result: ParseResult) -> ProgramInfo:
        if result.language != self.language or result.tree is None:
            return ProgramInfo(self.language, (), (), ())
        root = result.tree.root_node
        functions = tuple(
            self._function_info(node, result.source)
            for node in walk_named(root)
            if node.type in FUNCTION_NODES[self.language]
            and self._is_function_body(node)
        )
        classes = tuple(
            self._class_info(node, result.source)
            for node in walk_named(root)
            if node.type in CLASS_NODES[self.language]
            and self._is_class_declaration(node)
        )
        calls = tuple(
            self._call_info(node, result.source)
            for node in walk_named(root)
            if node.type in CALL_NODES[self.language]
            and (self.language != "Dart" or self._is_dart_invocation(node))
        )
        return ProgramInfo(self.language, functions, classes, calls)

    def _function_info(self, node, source: bytes) -> FunctionInfo:
        declaration, signature, body = self._function_parts(node)
        parameter_node = signature.child_by_field_name("parameters")
        if parameter_node is None:
            parameter_node = self._find_parameter_node(signature)
        branch_count, nesting_depth, nesting_line = self._complexity(body)
        return FunctionInfo(
            name=self._declaration_name(declaration, source, signature),
            start_line=declaration.start_point.row + 1,
            end_line=body.end_point.row + 1,
            start_column=declaration.start_point.column + 1,
            parameter_count=(
                self._parameter_count(parameter_node)
                if parameter_node is not None
                else self._direct_parameter_count(signature)
            ),
            branch_count=branch_count,
            nesting_depth=nesting_depth,
            nesting_line=nesting_line,
        )

    def _function_parts(self, node):
        if self.language != "Dart":
            return node, node, node
        if node.type == "method_signature":
            signature = next(
                child for child in node.named_children
                if child.type == "function_signature"
            )
        else:
            signature = node
        body = node
        parent = node.parent
        if parent is not None:
            siblings = parent.named_children
            try:
                declaration_index = siblings.index(node)
            except ValueError:
                declaration_index = -1
            body_index = declaration_index + 1
            if (
                declaration_index >= 0
                and body_index < len(siblings)
                and siblings[body_index].type == "function_body"
            ):
                body = siblings[body_index]
        return node, signature, body

    def _is_function_body(self, node) -> bool:
        if self.language != "Dart" or node.type != "function_signature":
            return True
        return node.parent is None or node.parent.type != "method_signature"

    def _class_info(self, node, source: bytes) -> ClassInfo:
        name = self._declaration_name(node, source)
        method_count = (
            None
            if self.language in {"Go", "C", "Rust"}
            else 0
        )
        for candidate in walk_named(node):
            if (
                candidate.type not in FUNCTION_NODES[self.language]
                or not self._is_function_body(candidate)
            ):
                continue
            parent = candidate.parent
            while parent is not None:
                if parent.type in CLASS_NODES[self.language]:
                    break
                parent = parent.parent
            if (
                parent is not None
                and self._same_node(parent, node)
                and method_count is not None
            ):
                method_count += 1
        return ClassInfo(
            name=name,
            start_line=node.start_point.row + 1,
            end_line=node.end_point.row + 1,
            method_count=method_count,
        )

    def _is_class_declaration(self, node) -> bool:
        if node.child_by_field_name("name") is not None:
            return True
        if self.language == "Go" and node.type == "type_declaration":
            return any(child.type == "type_spec" for child in node.named_children)
        return any(
            child.type in {
                "class_body", "declaration_list", "field_declaration_list",
                "body_statement",
            }
            for child in node.named_children
        )

    @staticmethod
    def _same_node(left, right) -> bool:
        return (
            left.type == right.type
            and left.start_byte == right.start_byte
            and left.end_byte == right.end_byte
        )

    def _call_info(self, node, source: bytes) -> CallInfo:
        call_node = node
        callee = (
            node.child_by_field_name("function")
            or node.child_by_field_name("name")
            or node.child_by_field_name("method")
        )
        if self.language == "Dart":
            parent = node.parent
            siblings = parent.named_children if parent is not None else []
            try:
                index = siblings.index(node)
            except ValueError:
                index = 0
            if index > 0:
                callee = siblings[index - 1]
                call_node = callee
        if callee is None:
            candidates = [
                child
                for child in node.named_children
                if child.type not in {"arguments", "argument_list", "call_suffix"}
            ]
            callee = candidates[0] if candidates else None
        name = self._identifier_text(callee, source) if callee is not None else "<dynamic>"
        return CallInfo(
            name=name or "<dynamic>",
            line=call_node.start_point.row + 1,
            column=call_node.start_point.column + 1,
            argument_count=self._argument_count(node),
        )

    def _argument_count(self, node) -> int | None:
        argument_node = (
            node.child_by_field_name("arguments")
            or node.child_by_field_name("argument_list")
        )
        if argument_node is None:
            for child in walk_named(node):
                if child.type in {"arguments", "argument_list", "value_arguments"}:
                    argument_node = child
                    break
        if argument_node is None and self.language == "Dart":
            argument_node = next(
                (child for child in walk_named(node) if child.type == "arguments"),
                None,
            )
        return len(argument_node.named_children) if argument_node is not None else None

    def _declaration_name(self, node, source: bytes, signature=None) -> str:
        for candidate in (node, signature):
            if candidate is None:
                continue
            named = candidate.child_by_field_name("name")
            if named is not None:
                value = node_text(named, source)
                if value:
                    return value
        if node.type in {"arrow_function", "function_expression"}:
            parent = node.parent
            while parent is not None and parent.type in {
                "variable_declarator",
                "assignment_expression",
            }:
                named = (
                    parent.child_by_field_name("name")
                    or parent.child_by_field_name("left")
                )
                if named is not None:
                    value = self._identifier_text(named, source)
                    if value:
                        return value
                parent = parent.parent

        if self.language == "Go" and node.type == "type_declaration":
            type_spec = next(
                (child for child in node.named_children if child.type == "type_spec"),
                None,
            )
            if type_spec is not None:
                name_node = type_spec.child_by_field_name("name")
                if name_node is not None:
                    return node_text(name_node, source)

        params = self._find_parameter_node(signature or node)
        declaration = signature or node
        body = declaration.child_by_field_name("body")
        if body is None:
            body = next(
                (
                    child for child in declaration.named_children
                    if child.type in PARAMETER_BLOCK_NODES
                    or child.type in {"class_body", "declaration_list", "field_declaration_list"}
                ),
                None,
            )
        limits = [
            item.start_byte
            for item in (params, body)
            if item is not None
        ]
        limit = min(limits) if limits else declaration.end_byte
        prefix_identifiers = [
            item
            for item in walk_named(declaration)
            if item.type in IDENTIFIER_NODES and item.end_byte <= limit
        ]
        if prefix_identifiers:
            return node_text(prefix_identifiers[-1], source)
        return "<anonymous>"

    @staticmethod
    def _identifier_text(node, source: bytes) -> str:
        if node.type in IDENTIFIER_NODES:
            return node_text(node, source)
        identifiers = [
            candidate
            for candidate in walk_named(node)
            if candidate.type in IDENTIFIER_NODES
        ]
        return node_text(identifiers[-1], source) if identifiers else node_text(node, source)

    @staticmethod
    def _find_parameter_node(node):
        return next(
            (candidate for candidate in walk_named(node) if candidate.type in PARAMETER_NODES),
            None,
        )

    @staticmethod
    def _parameter_count(parameter_node) -> int:
        children = [
            child
            for child in parameter_node.named_children
            if child.type not in {"comment", "line_comment", "block_comment"}
        ]
        if children and all(child.type == "parameter_declaration" for child in children):
            return sum(
                child.type in {"identifier", "simple_identifier"}
                for declaration in children
                for child in declaration.named_children
            )
        return len(children)

    @staticmethod
    def _direct_parameter_count(function_node) -> int | None:
        direct_parameter_types = {
            "parameter", "formal_parameter", "required_parameter",
            "simple_parameter",
        }
        count = sum(
            child.type in direct_parameter_types
            for child in function_node.named_children
        )
        return count or None

    def _complexity(self, body) -> tuple[int, int, int]:
        count = 0
        maximum_depth = 0
        nesting_line = body.start_point.row + 1
        stack = [(child, 0) for child in body.named_children]
        function_types = FUNCTION_NODES[self.language]
        while stack:
            node, depth = stack.pop()
            if node.type in function_types:
                continue
            current_depth = depth + 1 if node.type in BRANCH_NODES else depth
            count += node.type in BRANCH_NODES
            if current_depth > maximum_depth:
                maximum_depth = current_depth
                nesting_line = node.start_point.row + 1
            stack.extend((child, current_depth) for child in node.named_children)
        return count, maximum_depth, nesting_line

    def _is_dart_invocation(self, node) -> bool:
        parent = node.parent
        return parent is not None and parent.type == "expression_statement"


def create_default_adapter_registry() -> AdapterRegistry:
    registry = AdapterRegistry()
    registry.register(PythonAstAdapter())
    for language in FUNCTION_NODES:
        if language != "Python":
            registry.register(TreeSitterLanguageAdapter(language))
    return registry


DEFAULT_ADAPTER_REGISTRY = create_default_adapter_registry()
