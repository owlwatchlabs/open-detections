"""The scrub gate: what may not appear anywhere in the open-detections tree.

The same file runs in two places:
- in Owlwatch's detection library, with a private list of words that must never appear, on every pull request and
  release that builds the export;
- unchanged in the open repository's tests, with no private list.

It refuses:
- a 12-digit number (an AWS account id) outside the documentation examples below;
- an IP address outside the documentation ranges, 10.0.0.0/24, loopback and 0.0.0.0. A network written with a prefix
  of /16 or shorter is a range, not a host, and passes;
- an email address outside example.com, example.org and example.net, but for the security contact;
- an access key id or IAM unique id without EXAMPLE;
- a resource id (i-, vol-, snap-, sg-, vpc-, subnet-, eni-, ami-) that isn't an example form;
- a uuid that isn't an example form, but for a Sigma file's own id (sigma_id());
- an organization, OU, root, Identity Center instance or directory id that isn't an example form;
- a value under a credential key (sessionToken, secretAccessKey, any key ending in Token) other than the placeholder;
- a userAgent other than the placeholder;
- a high-entropy string of 40 characters or more (an AWS secret access key is 40), unless it is base64 that decodes
  to text (the text is then checked): one mixing capitals, small letters and digits with no word separators, or with
  a run of 16 such characters between them;
- one of Owlwatch's internal decision or ticket numbers;
- the NOTICE placeholder, unless the check is a draft;
- a word from the private list.
- a file that isn't text, but for the README's two pictures, which may hold a PNG's pixels and nothing else;
- in the README's banner (an SVG), anything but shapes: an element other than svg, defs, g, path, rect, circle and use,
  an attribute that isn't one of the few each of them draws with (so no event, style, xml:base or namespaced one), an
  href or url() that doesn't point inside the file, or a DOCTYPE.

A problem names the file and line, and the value masked. Python 3.12 standard library only.
"""
import base64
import binascii
import xml.etree.ElementTree as ElementTree
import ipaddress
import json
import math
import pathlib
import re
import uuid
import zlib

DOC_ACCOUNTS = frozenset({
    "111122223333", "444455556666", "777788889999", "999988887777", "123456789012", "210987654321",
    "333344445555", "555566667777", "666677778888", "888899990000", "222233334444", "999900001111",
    "000000000000", "000000000001", "111111111111", "222222222222", "333333333333", "999999999999",
})
DOC_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/24", "127.0.0.0/8", "2001:db8::/32", "::1/128"))
DOC_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
CONTACTS = frozenset({"security@getowlwatch.com"})     # the one real address the tree names: where to report a security issue
USER_AGENT = "example-client/1.0"
REDACTED = "EXAMPLE-REDACTED"
NOTICE_PLACEHOLDER = "COPYRIGHT-NAME-" + "NOT-GIVEN"    # in two parts, so this file never holds it

ACCOUNT = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![0-9.])")
IPV6 = re.compile(r"(?<![0-9A-Za-z:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/[0-9]{1,3})?(?![0-9A-Za-z:])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
KEY_ID = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|APKA|ASCA|AIPA|ACCA)[A-Z0-9]{12,}(?![A-Z0-9])")
RESOURCE = re.compile(r"(?<![A-Za-z0-9-])(i|vol|snap|sg|vpc|subnet|eni|ami)-([0-9a-f]{8}|[0-9a-f]{17})(?![0-9a-f])")
RESOURCE_EXAMPLE = re.compile(r"^(?:0+[0-9]{1,4}|1234567890abcdef0|12345678)$")
UUID = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])")
UUID_EXAMPLE = re.compile(r"^00000000-0000-4000-8000-[0-9a-f]{12}$")
# a Sigma rule's id (sigma/<rule id>.yml): uuid5 of this namespace and the rule id, so it can carry nothing else
SIGMA_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/owlwatchlabs/open-detections/sigma")


def sigma_id(rule):
    return str(uuid.uuid5(SIGMA_NAMESPACE, rule))
ORG = re.compile(r"(?<![A-Za-z0-9-])(o-[a-z0-9]{10,32}|ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}|r-[a-z0-9]{4,32}"
                 r"|ssoins-[0-9a-f]{16}|d-[0-9a-z]{10})(?![A-Za-z0-9-])")
ORG_EXAMPLE = re.compile(r"^(?:o-example[a-z0-9]*|o-abcdef1234|o-abc123def4|ou-exam-example[0-9]+|r-exam[0-9]*"
                         r"|ssoins-0+[0-9]+|ssoins-0123456789abcdef|d-0+[0-9]+|d-1234567890)$")
INTERNAL = re.compile(r"(?<![A-Za-z0-9])(?:R[0-9]{3}|OW-[0-9]{2,5})(?![A-Za-z0-9])")
TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
BASE64 = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")
CREDENTIAL_KEYS = ("sessiontoken", "secretaccesskey")
TEXT_FILES = (".py", ".json", ".jsonl", ".yml", ".yaml", ".md", ".txt", ".sha256", "")
HASH = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{40}(?:[0-9a-f]{24})?(?![0-9A-Za-z])")   # a commit or a file's sha256
PIECE = re.compile(r"[A-Za-z0-9+=]{16,}")
PICTURES = ("docs/report-dark.png", "docs/report-light.png")    # the README's pictures of the results page, made from the samples
PNG = b"\x89PNG\r\n\x1a\n"
BANNERS = ("docs/banner-dark.svg", "docs/banner-light.svg")      # the README's banner, drawn as shapes (export.py)
SVG = "{http://www.w3.org/2000/svg}"
_PAINT = ("fill", "stroke", "stroke-width", "transform", "id")
SVG_ATTRIBUTES = {                                                # each shape element, and the attributes it may carry
    "svg": frozenset({"width", "height", "viewBox", "role"}), "defs": frozenset(),
    "g": frozenset(_PAINT), "path": frozenset({"d", *_PAINT}), "rect": frozenset({"x", "y", "width", "height", "rx", "ry", *_PAINT}),
    "circle": frozenset({"cx", "cy", "r", *_PAINT}), "use": frozenset({"href", "x", "y", *_PAINT}),
}
INSIDE = re.compile(r"url\(\s*['\"]?([^)'\"]*)", re.I)
PNG_CHUNKS = (b"IHDR", b"IDAT", b"IEND")                    # pixels only: no text, metadata or other chunk


def credential_key(key):
    k = str(key).lower()
    return k in CREDENTIAL_KEYS or k.endswith("token")


def mask(value):
    text = str(value)
    return text[:2] + "…" + text[-2:] if len(text) > 6 else "…"


def _allowed_ip(text):
    address, _, prefix = text.partition("/")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True                                          # not an address (a version number, a time)
    if prefix and int(prefix) <= 16:
        return True                                          # a range, not a host
    return ip.is_unspecified or any(ip in network for network in DOC_NETWORKS if network.version == ip.version)


def _entropy(text):
    counts = {c: text.count(c) for c in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _decoded(text):
    """The text a base64 string holds, or None."""
    if not BASE64.match(text):
        return None
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        return raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def _mixed(text):
    return bool(re.search(r"[A-Z]", text) and re.search(r"[a-z]", text) and re.search(r"[0-9]", text))


def _secret_like(token):
    """A token that mixes capitals, small letters and digits with high entropy: whole, when it has no word separators
    (a key's / and + don't split it), or in a run of 16 between separators."""
    if not re.search(r"[-_.]", token) and _mixed(token) and _entropy(token) > 4.0:
        return True
    return any(re.search(r"[A-Z]", p) and re.search(r"[a-z]", p) and re.search(r"[0-9]", p) and _entropy(p) > 3.5
               for p in PIECE.findall(token))


def _ipv6_candidate(text):
    groups = text.split("/")[0].split(":")
    return text.count(":") >= 2 and any(len(g) >= 2 for g in groups)


def text_problems(text, denylist=(), draft=False, depth=0, pci=False):
    """[(kind, masked value)] for one string. pci: a PCI DSS line, whose requirement numbers (such as 10.2.1.x) read like
    addresses."""
    found = []
    text = HASH.sub("", text)
    for m in ACCOUNT.finditer(text):
        if m.group(0) not in DOC_ACCOUNTS:
            found.append(("account id", mask(m.group(0))))
    for m in IPV4.finditer(text) if not pci else ():
        if not _allowed_ip(m.group(0)):
            found.append(("ip address", mask(m.group(0))))
    for m in IPV6.finditer(text):
        if _ipv6_candidate(m.group(0)) and not _allowed_ip(m.group(0)):
            found.append(("ip address", mask(m.group(0))))
    for m in EMAIL.finditer(text):
        if m.group(1).lower() not in DOC_DOMAINS and m.group(0).lower() not in CONTACTS:
            found.append(("email", mask(m.group(0))))
    for m in KEY_ID.finditer(text):
        if "EXAMPLE" not in m.group(0):
            found.append(("key or unique id", mask(m.group(0))))
    for m in RESOURCE.finditer(text):
        if not RESOURCE_EXAMPLE.match(m.group(2)):
            found.append(("resource id", mask(m.group(0))))
    for m in UUID.finditer(text):
        if not UUID_EXAMPLE.match(m.group(0)):
            found.append(("uuid", mask(m.group(0))))
    for m in ORG.finditer(text):
        if not ORG_EXAMPLE.match(m.group(1)):
            found.append(("organization or Identity Center id", mask(m.group(1))))
    for m in INTERNAL.finditer(text):
        found.append(("internal reference", m.group(0)))
    if NOTICE_PLACEHOLDER in text and not draft:
        found.append(("NOTICE copyright name not given", NOTICE_PLACEHOLDER))
    lowered = text.lower()
    for word in denylist:
        if word and word.lower() in lowered:
            found.append(("denied word", mask(word)))
    for m in TOKEN.finditer(text):
        token = m.group(0)
        decoded = _decoded(token) if depth < 3 else None
        if decoded is not None:
            found += [(f"{kind} (in base64)", value) for kind, value in text_problems(decoded, denylist, draft, depth + 1)]
        elif _secret_like(token):
            found.append(("high-entropy string", mask(token)))
    for token in re.findall(r"[A-Za-z0-9+/]{20,40}={0,2}", text) if depth < 3 else ():
        decoded = _decoded(token)
        if decoded is not None and decoded.isprintable():
            found += [(f"{kind} (in base64)", value) for kind, value in text_problems(decoded, denylist, draft, depth + 1)]
    return found


def value_problems(value, denylist=(), draft=False, key=None):
    """[(kind, masked value)] for a decoded JSON value, with the key-based rules."""
    found = []
    if isinstance(value, dict):
        for k, v in value.items():
            found += text_problems(str(k), denylist, draft)
            found += value_problems(v, denylist, draft, key=k)
    elif isinstance(value, list):
        for v in value:
            found += value_problems(v, denylist, draft, key=key)
    elif isinstance(value, str):
        if key is not None and credential_key(key) and value not in ("", REDACTED):
            found.append(("credential value", mask(value)))
        elif key == "userAgent" and value != USER_AGENT:
            found.append(("userAgent", mask(value)))
        else:
            found += text_problems(value, denylist, draft)
    return found


def file_problems(path, root, denylist=(), draft=False):
    """[(relative path, line, kind, masked value)] for one file."""
    rel = path.relative_to(root).as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [(rel, 0, "not UTF-8 text", "")]
    found = []
    if path.suffix == ".json":
        try:
            data = json.loads(text)
        except ValueError:
            return [(rel, 0, "JSON that doesn't read", "")]
        found += [(rel, 0, kind, value) for kind, value in value_problems(data, denylist, draft)]
    sigma = path.parent.name == "sigma" and path.suffix == ".yml"
    for number, line in enumerate(text.splitlines(), 1):
        if path.name == "LICENSE":
            continue                                         # Apache's own text, byte for byte
        if sigma and line == f"id: {sigma_id(path.stem)}":
            continue                                         # the one uuid a Sigma file may hold: its own derived id
        pci = bool(re.search(r'^\s*pci:|"pci":', line))         # a PCI DSS line: its requirement numbers read like addresses
        found += [(rel, number, kind, value) for kind, value in text_problems(line, denylist, draft, pci=pci)]
    return found


def picture_problems(path, root):
    """One of the README's pictures: a PNG of pixels only, so nothing in it can be read as text. What the pixels show
    is the samples' page (website/open/picture.py), whose values the gate checks as the samples."""
    rel = path.relative_to(root).as_posix()
    data = path.read_bytes()
    if not data.startswith(PNG):
        return [(rel, 0, "a picture that isn't a PNG", "")]
    at, kinds = len(PNG), []
    while at + 12 <= len(data):
        size = int.from_bytes(data[at:at + 4], "big")
        kind = data[at + 4:at + 8]
        if at + 12 + size > len(data):
            break
        if zlib.crc32(data[at + 4:at + 8 + size]) != int.from_bytes(data[at + 8 + size:at + 12 + size], "big"):
            return [(rel, 0, "a PNG chunk whose checksum is wrong", "")]
        if kind not in PNG_CHUNKS:
            return [(rel, 0, "a PNG chunk that isn't pixels", kind.decode("ascii", "replace"))]
        kinds.append(kind)
        at += 12 + size
        if kind == b"IEND":
            break
    if at != len(data) or not kinds or kinds[0] != b"IHDR" or kinds[-1] != b"IEND":
        return [(rel, 0, "a PNG that doesn't end where it should", "")]
    return []


def banner_problems(path, root):
    """The README's banner: an SVG of shapes only. Nothing in it can run, load or point outside the file."""
    rel = path.relative_to(root).as_posix()
    text = path.read_text(encoding="utf-8")
    if re.search(r"<!(?!--)|<\?(?!xml\s)", text):
        return [(rel, 0, "an SVG with a DOCTYPE or a processing instruction", "")]
    try:
        top = ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        return [(rel, 0, "an SVG that doesn't parse", str(error)[:40])]
    found = []
    for element in top.iter():
        name = element.tag.removeprefix(SVG)
        if name not in SVG_ATTRIBUTES:
            found.append((rel, 0, "an SVG element that isn't a shape", name[:40]))
            continue
        for key, value in element.attrib.items():
            if key not in SVG_ATTRIBUTES[name]:                   # a namespaced key ({...}base) is never in the list
                found.append((rel, 0, "an SVG attribute that doesn't draw", key.rsplit("}", 1)[-1][:40]))
            elif key == "href" and not value.startswith("#") or any(not target.startswith("#")
                                                                   for target in INSIDE.findall(value)):
                found.append((rel, 0, "an SVG reference outside the file", value[:40]))
    return found


def workflow_problems(path, root):
    """A workflow may run only on GitHub's own runners (every runs-on is ubuntu-24.04, nothing names self-hosted), with
    no pull_request_target, no secret and no write permission."""
    rel = path.relative_to(root).as_posix()
    found = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if "self-hosted" in line:
            found.append((rel, number, "self-hosted runner", ""))
        if "pull_request_target" in line:
            found.append((rel, number, "pull_request_target (runs a fork's change with the repository's token)", ""))
        if "secrets." in line:
            found.append((rel, number, "a secret used", ""))
        if re.search(r":\s*write\b|write-all", line):
            found.append((rel, number, "a write permission", ""))
        m = re.match(r"\s*runs-on:\s*(.*?)\s*$", line)
        if m and m.group(1) != "ubuntu-24.04":
            found.append((rel, number, "runner other than ubuntu-24.04", m.group(1)[:40]))
    return found


def tree_problems(root, denylist=(), draft=False, paths=None):
    """Every problem in a tree, sorted. [] means the tree passes. paths: the files to read, relative to root (the open
    repository's tests pass what it ships and what git tracks there, never what a reader made there); None reads every
    file under root, as the export does on the folder it builds."""
    root = pathlib.Path(root)
    found = []
    every = (root.rglob("*") if paths is None else (root / p for p in paths))
    for path in sorted(p for p in every if p.is_file() and ".git" not in p.relative_to(root).parts):
        if path.relative_to(root).as_posix() in PICTURES:
            found += picture_problems(path, root)
            continue
        if path.relative_to(root).as_posix() in BANNERS:
            found += file_problems(path, root, denylist, draft) + banner_problems(path, root)
            continue
        if path.suffix not in TEXT_FILES:
            found.append((path.relative_to(root).as_posix(), 0, "a file that isn't text", ""))
            continue
        found += file_problems(path, root, denylist, draft)
        if path.parent.name == "workflows" and path.suffix in (".yml", ".yaml"):
            found += workflow_problems(path, root)
    return sorted(set(found))


if __name__ == "__main__":
    import sys
    problems = tree_problems(sys.argv[1] if len(sys.argv) > 1 else ".")
    for rel, line, kind, value in problems:
        print(f"{rel}:{line}: {kind} {value}".rstrip())
    print(f"{len(problems)} problems")
    sys.exit(1 if problems else 0)
