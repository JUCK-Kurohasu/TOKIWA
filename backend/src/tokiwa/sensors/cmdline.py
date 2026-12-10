"""Mask secrets passed on a process command line before it leaves the host (audit #70).

Why a separate masker: ``tokiwa.llm.redact.redact_text`` only knows ``keyword=value`` / ``keyword: value`` and
vendor token shapes. Command lines pass secrets as *separate arguments* (``--db-password X``), attached short
options (``mysql -pX``), ``user:pass`` option values (``curl -u admin:X``) and environment assignments
(``ARTEX_KEY=X ./run``). Those reached the server, the UI and the Copilot (LLM) unmasked.

What is masked (the value only; the option name stays so an analyst still sees *that* a secret was passed):

* long options whose name says "secret": ``--password X``, ``--db-password=X``, ``--api-key X``, ``--token X``,
  ``--requirepass X``, ``--passphrase X`` ... (see :data:`_SECRET_WORDS`). Options naming a *reference* to a
  secret (``--password-file``, ``--token-env``, ``--auth-url`` ...) are left alone, and so are values that look
  like a path (``/run/secrets/x``) — paths are what detection needs;
* program-specific short options, only for that program (``-p`` means *port* for ssh/nc/docker):
  ``mysql``-family ``-pX`` (attached only — ``mysql -p db`` prompts and ``db`` is the database), ``sshpass -p``,
  ``redis-cli -a``, ``mongosh -p``, ``openssl -k``, ``curl -u user:pass`` (password part), ``smbclient -U
  user%pass`` (password part);
* environment assignments ``NAME=value`` whose name ends in KEY / TOKEN / SECRET / PASS... (``ARTEX_KEY=X``,
  ``-e STRIPE_KEY=X``), and openssl's ``pass:X`` password sources;
* URL credentials with an empty user (``redis://:X@host``; ``user:pass@`` is already handled by ``redact_text``);
* signatures of signed URLs: the query values of ``sig`` / ``signature`` / ``X-Amz-Signature`` / ``X-Goog-Signature``
  (decided 2026-12-08). A presigned / SAS URL is a bearer credential until it expires and the signature is what makes
  it usable. ``key=`` stays (a common place for honeytokens, which are matched only on what survives masking) and so
  does ``code=`` (a generic name - country / promo codes - and OAuth codes are single-use and short-lived).
  ``token=`` / ``api_key=`` ... are masked by ``redact_text``.

Positional / program-specific forms (issue #247, option A: per-program rules, so ``-p`` / ``-w`` stay ports and
timeouts everywhere else; each form is masked only for the programs listed in :data:`_RULES`):

* ``ldapsearch``-family ``-w X`` (and ``ldappasswd -a X`` / ``-s X``), ``rdesktop -p X``, ``psexec -p X``,
  ``docker login -p X`` (only after the ``login`` subcommand: ``docker run -p 8080:80`` and
  ``docker -H tcp://h run -p 80:80`` are ports), ``xfreerdp /p:X`` (also ``/gp:`` and ``/pth:``, an NT hash is a
  credential too), ``lftp -u user,X`` (the part after the comma), ``keytool`` / ``jarsigner`` single-dash long options
  (``-storepass X``, ``-keypass X``, ``-srcstorepass`` ... ``-new``; the ``-storepass:env NAME`` / ``:file PATH``
  reference forms are left alone);
* ``htpasswd -b`` / ``-nb``: the last positional argument (after the file and user name);
* ``sqlplus user/X@db`` (the part between ``/`` and ``@``, only in the logon argument);
* Windows ``net use \\\\host\\share X /user:u`` (the argument after the share);
* impacket-style ``[domain/]user:X@host`` only for impacket programs (``secretsdump.py``, ``psexec.py``,
  ``impacket-wmiexec`` ... see :data:`_IMPACKET_TOOLS`), so ``image:tag@sha256:...`` elsewhere is untouched.

Program names are matched after dropping the directory (``/`` or ``\\``), lower-casing and a ``.exe`` suffix:
``C:\\Tools\\PsExec64.exe``, ``psexec.exe`` and ``/usr/bin/ldapsearch`` match. A shell separator (``&&`` ``||``
``|`` ``;`` ``&``) ends the current program's rules.

Never masked: the program (first token, or a token naming a known program such as ``ssh`` after ``sshpass -p X``),
option names, and path-like values. The result is idempotent (masking a masked line returns it unchanged).

Not covered (deliberately, to keep false positives low): generic high-entropy positional arguments (option B of
#247 was rejected: it would also destroy hashes, IDs and honeytokens), scheme-less ``user:pass@host`` for programs
not listed above, impacket ``-hashes`` / ``-aesKey``, ``net user <name> <pw>``, Oracle ``expdp`` / ``rman`` /
``sqlldr userid=...``, ``podman`` / ``nerdctl`` / ``helm`` registry logins, Java ``-Dxxx.password=X`` system
properties, PowerShell ``-Password`` style single-dash options, quoted arguments containing spaces (the line is
split on whitespace). ``redact_text`` still runs afterwards.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from itertools import pairwise

MASK = "[REDACTED:secret]"
_URL_MASK = "[REDACTED:cred]"

# Words (after splitting an option name on - _ .) that mark its value as a secret.
_SECRET_WORDS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pass",
        "pwd",
        "secret",
        "token",
        "apikey",
        "requirepass",
        "masterauth",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "bearer",
    }
)
_SECRET_PAIRS = frozenset({("api", "key"), ("access", "key"), ("secret", "key")})
# Last word of the option name that makes it a reference / setting rather than the secret itself.
_REFERENCE_WORDS = frozenset(
    {
        "file",
        "path",
        "dir",
        "directory",
        "env",
        "fd",
        "stdin",
        "cmd",
        "command",
        "url",
        "uri",
        "type",
        "method",
        "mode",
        "length",
        "len",
        "min",
        "max",
        "policy",
        "prompt",
        "helper",
        "source",
        "store",
        "plugin",
        "endpoint",
        "server",
        "host",
        "port",
        "user",
        "username",
        "name",
        "id",
        "header",
        "required",
        "expiry",
        "expires",
        "ttl",
        "timeout",
        "lifetime",
        "interval",
        "retries",
        "provider",
        "format",
        "mechanism",
    }
)
_ENV_SECRET_SUFFIXES = frozenset(
    {
        "KEY",
        "APIKEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "PWD",
        "PASSPHRASE",
        "AUTH",
        "CREDENTIALS",
    }
)
_ENV_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", re.S)
_EMPTY_USER_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://):([^/\s@]+)@")
# Signed-URL signature parameters: Azure SAS ``sig``, AWS SigV2 ``Signature``, SigV4 ``X-Amz-Signature``, GCS V4
# ``X-Goog-Signature``. TODO(verify): the parameter names are from memory of the vendors' docs (not re-checked here).
_URL_SIGNATURE = re.compile(r"(?i)([?&](?:sig|signature|x-amz-signature|x-goog-signature)=)([^&#\s'\"]+)")
_PATH_PREFIXES = ("/", "./", "../", "~/")
_QUOTES = "'\""


@dataclass(frozen=True)
class _Rule:
    """Program-specific short options. ``value``: next token or attached; ``attached``: attached value only;
    ``userpass``: value is ``user<delim>pass`` and only the part after the delimiter is secret."""

    value: frozenset[str] = frozenset()
    attached: frozenset[str] = frozenset()
    userpass: frozenset[str] = frozenset()
    delim: str = ":"
    names: frozenset[str] = frozenset()
    # A wrapper (``sshpass``) runs another command: its first positional argument starts a new program.
    wrapper: bool = False
    # Issue #247. ``long``: exact option names (``keytool -storepass``), value is the next token or after ``=``.
    long: frozenset[str] = frozenset()
    # ``slash``: attached options with a prefix (``xfreerdp /p:X``).
    slash: frozenset[str] = frozenset()
    # ``subcommands``: (name, rule) pairs; the first positional argument selects the rule that applies after it
    # (``docker login -p X`` vs ``docker run -p 80:80``). ``skip_value``: options of the program itself that take a
    # separate value, skipped while looking for the subcommand (``docker -H tcp://h login``).
    subcommands: tuple[tuple[str, _Rule], ...] = ()
    skip_value: frozenset[str] = frozenset()
    # Password as a positional argument: "htpasswd" (the last one, with -b), "sqlplus" (``user/pass@db``),
    # "impacket" (``user:pass@host``), "unc" (``net use \\host\share PASS``).
    positional: str = ""


_IMPACKET_TOOLS = (
    "addcomputer",
    "atexec",
    "changepasswd",
    "dcomexec",
    "finddelegation",
    "getadcomputers",
    "getadusers",
    "getnpusers",
    "getst",
    "gettgt",
    "getuserspns",
    "lookupsid",
    "mssqlclient",
    "netview",
    "psexec",
    "rdp_check",
    "reg",
    "rpcdump",
    "samrdump",
    "secretsdump",
    "services",
    "smbclient",
    "smbexec",
    "wmiexec",
    "wmipersist",
)
# ``secretsdump.py`` (upstream examples) and ``impacket-secretsdump`` (distro packages), lower case as ``_program`` makes
# it. No bare names: ``psexec`` is also Sysinternals', ``reg`` and ``services`` are Windows tools.
_IMPACKET_NAMES = frozenset(f"{t}.py" for t in _IMPACKET_TOOLS) | frozenset(
    f"impacket-{t}" for t in _IMPACKET_TOOLS
)

_MYSQL = _Rule(
    names=frozenset(
        {
            "mysql",
            "mariadb",
            "mysqldump",
            "mysqladmin",
            "mysqlimport",
            "mysqlshow",
            "mysqlcheck",
            "mysqlslap",
            "mysqlbinlog",
            "mysqlpump",
            "mysqlsh",
            "mariadb-dump",
            "mariadb-admin",
            "mariadb-import",
            "mariadb-show",
            "mariadb-check",
            "mariadb-binlog",
        }
    ),
    attached=frozenset({"-p"}),
)
_RULES: tuple[_Rule, ...] = (
    _MYSQL,
    _Rule(names=frozenset({"sshpass"}), value=frozenset({"-p"}), wrapper=True),
    _Rule(names=frozenset({"redis-cli", "valkey-cli", "keydb-cli"}), value=frozenset({"-a"})),
    _Rule(
        names=frozenset(
            {
                "mongo",
                "mongosh",
                "mongodump",
                "mongorestore",
                "mongoexport",
                "mongoimport",
                "mongostat",
                "mongotop",
                "mongofiles",
            }
        ),
        value=frozenset({"-p"}),
    ),
    _Rule(names=frozenset({"openssl"}), value=frozenset({"-k"})),
    _Rule(names=frozenset({"curl"}), userpass=frozenset({"-u", "--user", "-U", "--proxy-user"}), delim=":"),
    _Rule(
        names=frozenset({"smbclient", "rpcclient", "smbcacls", "smbget", "smbtree", "winexe"}),
        userpass=frozenset({"-U", "--user"}),
        delim="%",
    ),
    # ``net`` is Samba's (``net rpc ... -U user%pass``) and Windows' (``net use \\host\share PASS /user:u``).
    # TODO(verify): whether a Windows agent really reports ``net use`` / ``psexec`` command lines in this form.
    _Rule(
        names=frozenset({"net", "net1"}),
        userpass=frozenset({"-U", "--user"}),
        delim="%",
        subcommands=(("use", _Rule(positional="unc")),),
    ),
    # --- issue #247 (option A). Each form is specific to the listed programs: ``-p`` / ``-w`` of ssh, nc, ping ...
    # (and ldapsearch's ``-p``, a port) stay as they are.
    _Rule(
        names=frozenset(
            {
                "ldapsearch",
                "ldapmodify",
                "ldapadd",
                "ldapdelete",
                "ldapcompare",
                "ldapmodrdn",
                "ldapwhoami",
                "ldapexop",
            }
        ),
        value=frozenset({"-w"}),
    ),
    _Rule(names=frozenset({"ldappasswd"}), value=frozenset({"-w", "-a", "-s"})),
    _Rule(names=frozenset({"rdesktop"}), value=frozenset({"-p"})),
    # TODO(verify): Sysinternals tools also accept ``/p`` for ``-p``; only the dash form is handled.
    _Rule(names=frozenset({"psexec", "psexec64"}), value=frozenset({"-p"})),
    # TODO(verify): the global options of the docker CLI that take a separate value (from memory of ``docker --help``).
    _Rule(
        names=frozenset({"docker"}),
        subcommands=(("login", _Rule(value=frozenset({"-p"}))),),
        skip_value=frozenset(
            {
                "-H",
                "--host",
                "-c",
                "--context",
                "-l",
                "--log-level",
                "--config",
                "--tlscacert",
                "--tlscert",
                "--tlskey",
            }
        ),
    ),
    _Rule(names=frozenset({"lftp"}), userpass=frozenset({"-u"}), delim=","),
    _Rule(
        names=frozenset({"keytool"}),
        long=frozenset(
            {
                "-storepass",
                "-keypass",
                "-srcstorepass",
                "-srckeypass",
                "-deststorepass",
                "-destkeypass",
                "-new",
            }
        ),
    ),
    _Rule(names=frozenset({"jarsigner"}), long=frozenset({"-storepass", "-keypass"})),
    # TODO(verify): the executable names of FreeRDP 3 and the ``/gp:`` (gateway password) / ``/pth:`` (NT hash) options.
    _Rule(
        names=frozenset({"xfreerdp", "xfreerdp3", "wlfreerdp", "wlfreerdp3", "sdl-freerdp", "sdl-freerdp3"}),
        slash=frozenset({"/p:", "/gp:", "/pth:"}),
    ),
    _Rule(names=frozenset({"htpasswd"}), positional="htpasswd"),
    _Rule(names=frozenset({"sqlplus"}), positional="sqlplus"),
    # Explicit names on purpose: ``user:pass@host`` collides with ``image:tag@sha256:...`` for other programs.
    # TODO(verify): the list of impacket example scripts and the ``impacket-<tool>`` names of distro packages (Kali).
    _Rule(names=_IMPACKET_NAMES, positional="impacket"),
)
_BY_NAME: dict[str, _Rule] = {name: r for r in _RULES for name in r.names}
_EMPTY_RULE = _Rule()


def _program(token: str) -> str:
    name = token.strip(_QUOTES).replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _is_secret_option(name: str) -> bool:
    """``name`` without leading dashes, e.g. ``db-password``."""
    words = [w for w in re.split(r"[-_.]+", name.lower()) if w]
    if not words or words[0] == "no" or words[-1] in _REFERENCE_WORDS:
        return False
    if any(w in _SECRET_WORDS for w in words):
        return True
    return any(pair in _SECRET_PAIRS for pair in pairwise(words))


def _maskable(value: str) -> bool:
    v = value.strip(_QUOTES)
    return bool(v) and not v.startswith(MASK[:10]) and not v.startswith(_PATH_PREFIXES)


def _mask_userpass(value: str, delim: str) -> str:
    quote = value[0] if value[:1] in _QUOTES else ""
    user, sep, secret = value.strip(_QUOTES).partition(delim)
    if not sep or not secret or secret.startswith(MASK[:10]):
        return value
    return f"{quote}{user}{delim}{MASK}{quote}"


def _mask_env(token: str) -> str | None:
    m = _ENV_ASSIGN.match(token.strip(_QUOTES))
    if m is None:
        return None
    name = m.group(1).upper()
    last = name.rsplit("_", 1)[-1]
    if last in _ENV_SECRET_SUFFIXES or any(w in name for w in ("PASSWORD", "SECRET", "TOKEN", "APIKEY")):
        return token if m.group(2).startswith(MASK[:10]) else f"{m.group(1)}={MASK}"
    return None


# Tokens that end the current command (``bash -c "htpasswd -b f u X && echo ok"``).
_SEPARATORS = frozenset({"&&", "||", "|", "|&", ";", "&"})
# ``user/pass@db`` / ``user/pass`` of sqlplus: user, password (or a quoted one), the rest (``@db`` ...). Leading quotes
# are kept, so ``"sys/pw as sysdba"`` split on spaces still works. An empty user (``/nolog``, ``/@db``) is no logon.
_SQLPLUS_LOGON = re.compile(r"""^(['"]*)([^/@\s'"][^/@\s]*)/("[^"]*"|[^@\s'"]+)(.*)$""")
# impacket target ``[domain/]user:pass@host``; the password runs to the *last* ``@`` as impacket parses it.
_IMPACKET_TARGET = re.compile(r"""^(['"]*)((?:[^/@:\s'"]*/)?[^/@:\s'"]+):(.+)@([^@'"]*)(['"]*)$""")


@dataclass
class _Segment:
    """State for the arguments of one program; a new program or a shell separator starts a new segment."""

    rule: _Rule = _EMPTY_RULE
    sub_wait: bool = False  # the first positional argument is the subcommand (``docker login``, ``net use``)
    skip_next: bool = False  # the next token is the value of an option that is not a secret
    args: list[int] = field(default_factory=list)  # htpasswd: token indexes of the positional arguments
    batch: bool = False  # htpasswd -b
    no_file: bool = False  # htpasswd -n (no password file argument)
    after_unc: bool = False  # net use: the argument after the share is the password
    logon_done: bool = False  # sqlplus: the logon argument (or the script) has been seen


def _start(rule: _Rule) -> _Segment:
    return _Segment(rule=rule, sub_wait=bool(rule.subcommands))


def _finish(seg: _Segment, tokens: list[str]) -> None:
    """htpasswd -b / -nb: the password is the last positional argument (after the file and the user name)."""
    if seg.rule.positional != "htpasswd" or not seg.batch or len(seg.args) < (2 if seg.no_file else 3):
        return
    i = seg.args[-1]
    body = tokens[i].rstrip(";")
    if body.strip(_QUOTES) and not body.strip(_QUOTES).startswith(MASK[:10]):
        tokens[i] = MASK + tokens[i][len(body) :]


def _scan(seg: _Segment, tokens: list[str], i: int) -> bool:
    """Rules that need more than one token of context (subcommands, positional passwords). True: token handled."""
    tok = tokens[i]
    core = tok.strip(_QUOTES)
    rule = seg.rule
    if seg.skip_next:
        seg.skip_next = False
        return True
    dash = core.startswith("-") and len(core) > 1  # a lone ``-`` is stdin, not an option
    if seg.sub_wait:
        if not dash:
            seg.sub_wait = False
            sub = dict(rule.subcommands).get(core.lower())
            if sub is not None:
                seg.rule = sub
            return True
        if core in rule.skip_value:
            seg.skip_next = True
            return True
    if dash:
        if rule.positional == "htpasswd" and not core.startswith("--"):
            for j, ch in enumerate(core[1:], 1):
                if ch in "Cr":  # -C cost, -r rounds take a value
                    seg.skip_next = j == len(core) - 1
                    break
                seg.batch = seg.batch or ch == "b"
                seg.no_file = seg.no_file or ch == "n"
            return True
        return False
    for prefix in rule.slash:
        if core.startswith(prefix) and len(core) > len(prefix):
            if not core[len(prefix) :].startswith(MASK[:10]):
                tokens[i] = prefix + MASK
            return True
    kind = rule.positional
    if kind == "htpasswd":
        seg.args.append(i)
        return True
    if kind == "sqlplus":
        if not seg.logon_done:
            m = _SQLPLUS_LOGON.match(tok)
            if core.startswith("@") or m:  # ``@script args``: the rest are the script's arguments
                seg.logon_done = True
            if m and not m.group(3).startswith(MASK[:10]):
                tokens[i] = f"{m.group(1)}{m.group(2)}/{MASK}{m.group(4)}"
        return True
    if kind == "impacket":
        m = _IMPACKET_TARGET.match(tok)
        if m is None:
            return False
        if not m.group(3).startswith(MASK[:10]):
            tokens[i] = f"{m.group(1)}{m.group(2)}:{MASK}@{m.group(4)}{m.group(5)}"
        return True
    if kind == "unc":
        if core.startswith("\\\\"):
            seg.after_unc = True
            return True
        if seg.after_unc:
            if core.startswith("/") or core.startswith("-"):  # ``/user:x`` may come before the password
                return True
            seg.after_unc = False
            if core != "*" and not core.startswith(MASK[:10]):  # ``*`` asks for the password
                tokens[i] = MASK
            return True
    return False


def mask_argv(argv: Sequence[str] | str) -> str:
    """Return the command line as one string (argv joined by spaces) with argument secrets masked."""
    line = " ".join(str(a) for a in argv) if not isinstance(argv, str) else argv
    if not line:
        return line
    parts = re.split(r"(\s+)", line)
    tokens = parts[0::2]
    seg = _Segment()
    mask_next: str | None = None  # "value" | "userpass:<delim>"
    first = True
    for i, tok in enumerate(tokens):
        if not tok:
            continue
        core = tok.strip(_QUOTES)
        if first:
            env = _mask_env(tok)  # ``ARTEX_KEY=X ./run`` written as one string
            if env is not None:
                tokens[i] = env
                continue
            first = False
            seg = _start(_BY_NAME.get(_program(tok), _EMPTY_RULE))
            continue
        if core in _SEPARATORS:
            _finish(seg, tokens)
            seg, mask_next = _Segment(), None
            continue
        if mask_next is not None:
            pending, mask_next = mask_next, None
            if not core.startswith("-"):
                if pending == "value":
                    if _maskable(tok):
                        tokens[i] = MASK
                else:
                    tokens[i] = _mask_userpass(tok, pending.split(":", 1)[1])
                continue
        if _scan(seg, tokens, i):
            if tok.endswith(";") and seg.rule.positional == "htpasswd":
                _finish(seg, tokens)  # ``htpasswd -b f u X; echo ok``
                seg = _Segment()
            continue
        rule = seg.rule
        prog = _BY_NAME.get(_program(tok))
        if not core.startswith("-") and (prog is not None or rule.wrapper):
            _finish(seg, tokens)
            seg = _start(prog or _EMPTY_RULE)  # ``sshpass -p X ssh -p 2222``: ssh's -p is a port again
            continue
        if core.startswith("-") and len(core) > 1:
            name, eq, value = core.partition("=")
            short = name[:2] if not name.startswith("--") else name
            if name in rule.long:
                if eq:
                    if value and _maskable(value):
                        tokens[i] = f"{name}={MASK}"
                else:
                    mask_next = "value"
                continue
            if name in rule.userpass:
                if eq:
                    tokens[i] = f"{name}={_mask_userpass(value, rule.delim)}"
                else:
                    mask_next = f"userpass:{rule.delim}"
                continue
            if not name.startswith("--") and short in rule.userpass and len(name) > 2:
                tokens[i] = f"{short}{_mask_userpass(core[2:], rule.delim)}"
                continue
            if not name.startswith("--") and (short in rule.value or short in rule.attached):
                attached = core[2:]
                if attached:
                    if not attached.startswith(MASK[:10]):
                        tokens[i] = f"{short}{MASK}"
                elif short in rule.value:
                    mask_next = "value"
                continue
            if name.startswith("--") and _is_secret_option(name.lstrip("-")):
                if eq:
                    if value and _maskable(value):
                        tokens[i] = f"{name}={MASK}"
                else:
                    mask_next = "value"
                continue
            continue
        env = _mask_env(tok)
        if env is not None:
            tokens[i] = env
            continue
        if core.startswith("pass:") and len(core) > 5 and not core[5:].startswith(MASK[:10]):
            tokens[i] = f"pass:{MASK}"  # openssl -passin pass:X
    _finish(seg, tokens)
    parts[0::2] = tokens
    out = _EMPTY_USER_URL.sub(lambda m: f"{m.group(1)}{_URL_MASK}@", "".join(parts))
    return _URL_SIGNATURE.sub(
        lambda m: m.group(0) if m.group(2).startswith(MASK[:10]) else f"{m.group(1)}{MASK}", out
    )


# Interpreter names that may run the ``tokiwa`` console script or ``-m tokiwa`` (python, python3, python3.12, pythonw).
_PYTHON = re.compile(r"^(?:python|pypy)[0-9.]*w?$")
_SUBCOMMAND = re.compile(r"^[a-z][a-z0-9-]*$")
# Interpreter options that take a separate value (``python -X dev -W ignore tokiwa ...``).
_PYTHON_VALUE_OPTIONS = frozenset({"-X", "-W", "-Q"})


def tokiwa_command(argv: Sequence[str] | str) -> str | None:
    """``tokiwa <subcommand...> [arguments withheld]`` for a TOKIWA process itself, else None (issue #214).

    Why withhold instead of mask: the Gate and the Agent are long-running listeners, so the host sensor reports
    their command line, and ``--token tkw_...`` there is an ``ingest`` + ``gate`` credential (#143). Masking catches
    the documented spellings, but every new option of TOKIWA's own CLI would have to be known to the masker; the
    subcommand (``tokiwa gate run``) is what an analyst needs. Recognised: ``tokiwa ...`` (console script or
    ``tokiwa.exe``), ``<python> [-opts] /path/tokiwa ...`` and ``<python> [-opts] -m tokiwa[.sub] ...``.

    Residual risk: any process whose argv starts like this is shown without its arguments, so a malicious binary
    named ``tokiwa`` hides its arguments too. Its name, executable path and user are still reported.
    """
    tokens = argv.split() if isinstance(argv, str) else [str(a) for a in argv]
    if not tokens:
        return None
    rest: list[str]
    if _program(tokens[0]) == "tokiwa":
        rest = tokens[1:]
    elif _PYTHON.match(_program(tokens[0])):
        i, found = 1, False
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-m" or (tok.startswith("-m") and len(tok) > 2):
                module = tokens[i + 1] if tok == "-m" and i + 1 < len(tokens) else tok[2:]
                found = module.split(".", 1)[0] == "tokiwa"
                i += 2 if tok == "-m" else 1
                break
            if tok.startswith("-c") or tok == "-":
                return None
            if tok in _PYTHON_VALUE_OPTIONS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            found = _program(tok) in ("tokiwa", "tokiwa-script.py")
            i += 1
            break
        if not found:
            return None
        rest = tokens[i:]
    else:
        return None
    words: list[str] = []
    for tok in rest[:3]:
        if not _SUBCOMMAND.match(tok):
            break
        words.append(tok)
    return " ".join(["tokiwa", *words, "[arguments withheld]"])
