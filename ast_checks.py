"""AST-based checks for Python code.

Unlike regex rules, these understand code structure: they walk the real
``ast`` tree, so ``eval("1+1")`` is still eval, but a comment mentioning
eval is not. Each check is keyed by the ``ast`` id of its rule in rules.py.
Only the Python standard library is used.
"""

import ast

USER_NAME_HINTS = ("user", "input", "req", "param", "query", "name", "path",
                   "file", "filename", "arg")


def dotted(node):
    """Return the dotted name of a call target, e.g. ``os.system``."""
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _is_const_str(node, value=None):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return value is None or node.value == value
    return False


def _kw(node, name):
    for k in node.keywords:
        if k.arg == name:
            return k.value
    return None


def _name_looks_userish(node):
    if isinstance(node, ast.Name):
        low = node.id.lower()
        return any(h in low for h in USER_NAME_HINTS)
    if isinstance(node, ast.Subscript):
        return _name_looks_userish(node.value)
    if isinstance(node, ast.Attribute):
        return _name_looks_userish(node.value)
    return False


def _contains_call(node, names):
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            if dotted(child.func) in names or (
                    isinstance(child.func, ast.Name)
                    and child.func.id in names):
                return True
    return False


class PythonASTVisitor(ast.NodeVisitor):
    """Walk a Python AST and collect (rule_id, line, column, snippet)."""

    def __init__(self):
        self.hits = []

    def hit(self, rule_id, node, snippet=""):
        self.hits.append((rule_id, getattr(node, "lineno", 1),
                          getattr(node, "col_offset", 0), snippet))

    # ------------------------------------------------------------ calls
    def visit_Call(self, node):
        name = dotted(node.func)
        short = name.split(".")[-1]

        if name == "eval":
            self.hit("P-01", node)
        elif name == "exec":
            self.hit("P-02", node)
        elif name == "__import__" and node.args and not _is_const_str(node.args[0]):
            self.hit("P-03", node)
        elif name == "compile":
            self.hit("P-04", node)
        elif name in ("pickle.loads", "pickle.load", "pickle.Unpickler"):
            self.hit("P-05", node)
        elif name in ("marshal.loads", "marshal.load", "marshal.dumps"):
            self.hit("P-06", node)
        elif name == "yaml.load":
            loader = _kw(node, "Loader")
            if loader is None:
                self.hit("P-07", node)
            elif dotted(loader) in ("yaml.Loader", "yaml.UnsafeLoader",
                                    "Loader", "UnsafeLoader"):
                self.hit("P-07", node)
        elif name == "shelve.open":
            self.hit("P-08", node)
        elif name.startswith("subprocess."):
            shell = _kw(node, "shell")
            if isinstance(shell, ast.Constant) and shell.value is True:
                self.hit("P-09", node)
            if any(_contains_call(a, {"input"}) for a in node.args):
                self.hit("P-26", node)
        elif name == "os.system":
            self.hit("P-10", node)
            if any(_contains_call(a, {"input"}) for a in node.args):
                self.hit("P-26", node)
        elif name == "os.popen":
            self.hit("P-11", node)
        elif name.startswith("os.exec") or name.startswith("os.spawn"):
            self.hit("P-12", node)
        elif name in ("hashlib.md5",):
            self.hit("P-13", node)
        elif name in ("hashlib.sha1",):
            self.hit("P-14", node)
        elif name == "hashlib.new" and node.args and _is_const_str(node.args[0]):
            if node.args[0].value.lower() in ("md5", "sha1"):
                self.hit("P-36", node)
        elif name == "hashlib.pbkdf2_hmac":
            iters = _kw(node, "iterations")
            if iters is None and len(node.args) >= 4:
                # pbkdf2_hmac(hash, password, salt, iterations, ...)
                iters = node.args[3]
            if isinstance(iters, ast.Constant) and isinstance(iters.value, int) \
                    and iters.value < 100000:
                self.hit("P-32", node)
        elif name in ("ssl._create_unverified_context",):
            self.hit("P-16", node)
        elif name == "ssl.SSLContext":
            pass
        elif "CERT_NONE" in ast.dump(node):
            self.hit("P-16", node)
        elif name.startswith("requests.") or name.startswith("urllib3."):
            verify = _kw(node, "verify")
            if isinstance(verify, ast.Constant) and verify.value is False:
                self.hit("P-17", node)
            if node.args and isinstance(node.args[0], ast.Name):
                self.hit("P-35", node)
        elif name in ("jwt.decode", "jwt.api_jwt.decode"):
            verify = _kw(node, "verify")
            if isinstance(verify, ast.Constant) and verify.value is False:
                self.hit("P-18", node)
            algs = _kw(node, "algorithms")
            if isinstance(algs, (ast.List, ast.Tuple)):
                if any(_is_const_str(e, "none") for e in algs.elts):
                    self.hit("P-18", node)
            opts = _kw(node, "options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values):
                    if _is_const_str(k, "verify_signature") \
                            and isinstance(v, ast.Constant) and v.value is False:
                        self.hit("P-18", node)
        elif name.endswith(".run") and isinstance(node.func, ast.Attribute):
            debug = _kw(node, "debug")
            if isinstance(debug, ast.Constant) and debug.value is True:
                self.hit("P-19", node)
            host = _kw(node, "host")
            if _is_const_str(host, "0.0.0.0"):
                self.hit("P-31", node)
        elif name == "render_template_string":
            if node.args and not _is_const_str(node.args[0]):
                self.hit("P-22", node)
        elif name in ("jinja2.Environment", "Environment"):
            ae = _kw(node, "autoescape")
            if isinstance(ae, ast.Constant) and ae.value is False:
                self.hit("P-23", node)
        elif name in ("xml.etree.ElementTree.parse",
                      "xml.etree.ElementTree.fromstring",
                      "ElementTree.parse", "ElementTree.fromstring",
                      "ET.parse", "ET.fromstring",
                      "etree.parse", "etree.fromstring"):
            self.hit("P-24", node)
        elif name in ("tarfile.open",) and False:
            pass
        elif short == "extractall":
            self.hit("P-25", node)
        elif name == "tempfile.mktemp":
            self.hit("P-30", node)
        elif name == "os.chmod" and len(node.args) >= 2:
            mode = node.args[1]
            if isinstance(mode, ast.Constant) and mode.value == 0o777:
                self.hit("P-34", node)
        elif name in ("Crypto.Cipher.DES.new", "Crypto.Cipher.ARC4.new",
                      "Cryptodome.Cipher.DES.new", "Cryptodome.Cipher.ARC4.new",
                      "DES.new", "ARC4.new"):
            self.hit("P-33", node)
        elif name.endswith(".bind") and node.args \
                and _is_const_str(node.args[0], "0.0.0.0"):
            self.hit("P-31", node)
        elif short == "bind" and node.args and isinstance(node.args[0], ast.Tuple):
            elts = node.args[0].elts
            if elts and _is_const_str(elts[0], "0.0.0.0"):
                self.hit("P-31", node)
        elif name == "markupsafe.Markup" or name == "Markup":
            if node.args and not _is_const_str(node.args[0]):
                self.hit("P-37", node)
        elif name in ("dill.loads", "dill.load", "cloudpickle.loads",
                      "cloudpickle.load"):
            self.hit("P-38", node)
        elif name == "open":
            if node.args and _name_looks_userish(node.args[0]):
                self.hit("P-28", node)
        elif name == "os.path.join":
            if any(_name_looks_userish(a) for a in node.args):
                self.hit("P-29", node)
        elif name in ("execute", "executemany") or short in ("execute", "executemany"):
            if node.args:
                first = node.args[0]
                if isinstance(first, (ast.BinOp, ast.JoinedStr)) or (
                        isinstance(first, ast.Call)
                        and isinstance(first.func, ast.Attribute)
                        and first.func.attr == "format"):
                    self.hit("P-27", node)
        elif name == "Template" and node.args and not _is_const_str(node.args[0]):
            # jinja2.Template(user_text) -- the .render() call is checked below
            pass
        self.generic_visit(node)

    def visit_Attribute(self, node):
        # Any real use of CERT_NONE disables TLS verification.
        if node.attr == "CERT_NONE":
            self.hit("P-16", node)
        # jinja2 Template(...).render(variable) -- SSTI via render of a
        # Template built from a variable.
        if node.attr == "render" and isinstance(node.value, ast.Call):
            inner = node.value
            if dotted(inner.func) in ("jinja2.Template", "Template") \
                    and inner.args and not _is_const_str(inner.args[0]):
                self.hit("P-22", node)
        self.generic_visit(node)

    # ------------------------------------------------------ assignments
    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                low = target.id.lower()
                if low in ("secret_key", "app_secret", "django_secret_key") \
                        and isinstance(node.value, ast.Constant) \
                        and isinstance(node.value.value, str) \
                        and len(node.value.value) >= 8:
                    self.hit("P-20", node)
                if target.id == "DEBUG" and isinstance(node.value, ast.Constant) \
                        and node.value.value is True:
                    self.hit("P-21", node)
                if any(h in low for h in ("token", "secret", "password", "otp", "key")):
                    if isinstance(node.value, ast.Call) \
                            and dotted(node.value.func).startswith("random."):
                        self.hit("P-15", node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name) and node.value is not None:
            fake = ast.Assign(targets=[node.target], value=node.value,
                              lineno=node.lineno, col_offset=node.col_offset)
            self.visit_Assign(fake)
        self.generic_visit(node)


def scan_python_ast(source, filename="<string>"):
    """Parse Python source and return a list of AST finding dicts.

    Returns [] when the file does not parse; a syntax error is not a
    security finding, it is reported by the scanner as a parse note.
    """
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return None  # signals "could not parse"
    visitor = PythonASTVisitor()
    visitor.visit(tree)
    out = []
    for rule_id, line, col, _snippet in visitor.hits:
        out.append({"rule_id": rule_id, "line": line, "col": col})
    return out
