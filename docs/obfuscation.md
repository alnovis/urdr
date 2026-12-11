# Obfuscation

Everything a tool returns goes to the model provider of whatever client is
connected. So sensitive values are replaced in the server, always, before any
output is built. Which provider the client uses does not change this. Who can
get around it, and how: [threat-model.md](threat-model.md).

## Pipeline

Analysis and output run on two lanes (architecture.md, "Two lanes"). The
profile engine reads raw decoded messages: an entity pattern built from the
key breaks on `<key>`, and a `payload` group needs the raw payload. Nothing on
that lane produces output. Everything that reaches a model or a terminal goes
through the sanitizer and becomes `SafeText`, the only text type the renderer
accepts; only the sanitizer can construct it, so output built from an
unsanitized value does not compile.

For every message and every string that reaches output:

1. **Unicode** (`NormText` in `urdr-model`, whose only constructor does it).
   NFKC; every decimal digit of any script (Unicode `Nd`)
   replaced by its ASCII digit; control characters (except newline and tab),
   bidi and zero-width characters removed. This comes first: a hidden
   character splits a value so that no detector matches it, and removing the
   character later would join the value again in the output. Full-width `<`
   and `>` become ASCII only here, so forged tokens written with them are
   caught by step 3.
2. **Decode** URL encoding, JSON string escapes, JSON inside text and base64
   candidates (see "Decoding candidates"), up to depth 3, with step 1 repeated
   after every layer: `%E2%80%8B` becomes a zero-width character only after
   decoding. Composite formats are recognized before their parts are decoded,
   at every level (see "Composite formats"). Payloads that need a schema are
   decoded only by a rule's binding, see "Schema-described payloads". A
   payload that does not decode, anything still decodable past depth 3, and
   anything left when the limits run out (see "Limits") becomes an
   `<opaque>` node.
3. **Forged tokens** in text nodes are escaped (see "Tokens"). No real token
   exists yet at this point, so everything that looks like one is forged.
4. **Allowlist** over the tree: structured fields and JSON keys pass only if
   listed, see "Allow-list paths".
5. **Detectors and path categories** replace values with token nodes, `<key>`
   or `<opaque>`.
6. **Render** from the tree only. The encoded source of a decoded value never
   reaches output: the model reads base64 and URL encoding almost as plain
   text, so an original left in the output would carry everything detectors
   cannot catch (names, addresses, keys not allowed). The sanitized tree has
   no node that could hold one. Token nodes become text here; data blocks
   are fenced by more backticks than any run inside them (mcp.md,
   "Sanitizing").

Tokens, `<key>` and `<opaque>` are tree nodes until step 6, so step 3 cannot
touch them. Strings from the analysis lane -- group values in labels, service
names, values in checks -- go through steps 1, 3 and 5, and a group value
also obeys its declared type or category (profiles.md, "Group values in
output").

### Invariants

1. Decoding reveals structure; it does not classify sensitivity. Detectors
   classify, the sanitizer applies the disclosure policy.
2. Structural recognition precedes generic decoding, and runs again on every
   decoded representation.
3. Decoding keeps what detectors need: the original stays in the raw tree
   until classification and sanitizing are done.
4. Successful decoding never weakens the classification of the original: a
   recognized credential is replaced whole, whatever its decoded parts hold.
5. Running out of a resource limit never discloses raw data.
6. Original representations never reach output.

## Tokens

Pseudonymization, not masking: replacing every email with `<email>` hides that
two messages carry the same buyer. A stable token keeps the link and drops the
value.

```
token     = "<" category ":" hex12 ">"          e.g. <email:3fa91c0e7b2d>
hex12     = first 48 bits of HMAC-SHA256(epoch_key, canonical(value))
epoch_key = HMAC-SHA256(master, epoch_id)
```

- **48 bits.** 32 bits collide with ~1.2% probability at 10 000 distinct
  values and ~25% at 50 000; a collision merges two buyers into one, a false
  conclusion exactly where stable tokens matter. At 48 bits and 50 000 values
  it is ~4e-6. Within one response the server sees all values: if two
  different values share a prefix, both tokens are extended to 16 hex.
- **Canonical form first.** Per category: email lower-cased; phone in E.164
  (needs `phone_region` in config for numbers without a country code); card and
  other numeric IDs as a digit string; IBAN upper-case without spaces. A
  config category declares `canonical = "lower" | "digits" | "e164" | "none"`.
- **Category only in the label**, not in the HMAC input. Where detectors
  overlap, a fixed priority decides the label: built-ins in a documented order,
  then config categories in file order.
- **Epochs.** By default each process draws a random `epoch_id` at start; it
  is printed in the `timeline` header (`epoch 7c41a2d9e0b35f18`), and in the
  CLI also before a page of `urd messages` and `urd message`. Tokens are
  stable within a process (every handle) and differ across processes, so the
  provider cannot link one value across conversations. Without the master
  secret, `epoch_id` is useless. A client that restarts the server mid-
  conversation starts a new epoch; the server instructions tell the model that
  tokens from different epochs are not comparable.
- **Team mode:** `epoch = "fixed"` with a shared master secret from a secret
  manager on the team server. Tokens are then the same for every person and
  every process, so a token in a ticket means the same thing to a colleague.
  Explicit opt-in; it trades unlinkability for shared vocabulary.
- **Token scheme version.** Unicode normalization, canonical forms and the
  priority of categories decide which token a value gets. The header prints
  `tokens N` next to the epoch; `N` goes up only when one of these changes.
  `urd reveal` refuses a token of another version and names both versions.
  The version is not part of the key derivation: that would change every
  token on every bump, including tokens of categories whose canonical form
  stayed the same, and tokens in tickets would all break at once. Phone
  numbers are parsed with the `phonenumber` crate and its built-in metadata,
  pinned to one version: raising it can change which numbers are found and
  their E.164 form, so every raise decides whether `N` goes up.
- **Forged tokens.** A string in the source text that looks like a token is
  rewritten so it cannot be mistaken for one: `<email:000000000000>` becomes
  `<!email:000000000000>`; no real token starts with `<!`. A literal `<key>`
  becomes `<!key>` the same way.
- **Opaque values.** Long high-entropy strings that no category recognizes
  (UUIDs, trace IDs, API keys) become `<opaque:hex12>` instead of being cut:
  the value is gone, the link stays.

## Master secret

Stored per [threat-model.md](threat-model.md) as `URDR_MASTER`, 32 random
bytes in 64 hex digits; on a team server, its secret manager. Looked up in
the system key store, then among systemd credentials, then in the file
`secret/master` of the config directory. The file must be readable by its
owner only: one open to the group or others is refused on every read, not
only when made, with the fix (`chmod 600 <path>`), as ssh does with keys.

The file, its lock and the copy written aside all live in `secret/`, mode
0700, made at the first start even when the key store holds the master.
One directory that always exists is one path for a client to deny
(clients/README.md); a sandbox entry for a file that does not exist yet
has no effect on Linux.

Made when first needed, under a lock on `secret/.master.lock` in the config
directory: the process takes the lock, looks again, and makes one only if
no place holds one yet, so two processes started together (the MCP server
and a CLI command) agree on it. It goes into the key store, or into the
file with mode 0600 when there is no store; the file is written aside and
renamed into place, so a process reading it without the lock never sees
it half written. A store that is there but
refuses (a denied keychain prompt, a locked keyring) may hold the master,
so none is made elsewhere: urd refuses until the store answers, since a
second master would leave every earlier token unrevealable. For the same
reason `urd secret remove` takes no master; replacing it would be a
command of its own, with a warning.

## Revealing

There is no reveal tool for the model: whatever it returns goes to the model.
A person runs `urd reveal <token> --epoch <epoch_id> --profile ... --key ...
--source ... --from ... --to ...`; it fetches the same messages again with
the master and that epoch, and shows the canonical value whose token
matches, on twelve or sixteen digits as the token has them; when several
values share them, all are shown. Locally it is friction: a controlling
terminal, a confirmation, the value written to the terminal and never to
stdout (threat-model.md). `--tokens N` names the token scheme of the
header; another scheme than this urd's is refused. A token of a category
not of class `contact` -- `card`, `iban`, `jwt`, `bearer`, `connection`,
`secret`, `opaque`, and a config category without `class = "contact"` --
is a credential: it needs `--credential`, and the confirmation says the
value will be shown. A profile author who wants a category revealed without
the flag gives it `class = "contact"`.

Every process builds its tokens on the stored master. When it cannot have
it (the store refuses, the file is open to others), it uses a random one,
warns on stderr, and its headers say so: `epoch 7c41a2d9e0b35f18 (not
revealable: key store refused) | tokens 2`, so a person who later wants a
value knows at once that it cannot be had.
On the team server `token` computes a token for a value typed on a page, so a
person can hand a sensitive key to the model (mcp.md, "Sensitive keys");
locally the server asks for such a key through elicitation and needs no
`urd token`. Both are oracles -- guessing values and checking them -- so on
the team server both are confirmed with a passkey in the browser, with values
shown only there, plus rate limits (boundary; see threat-model.md). Revealing
works only while the backend keeps the messages.

## Coverage, honestly

| Category | Where it is caught |
|---|---|
| email, phone, card number (Luhn), IBAN (mod-97), JWT, bearer and basic credentials, connection string, secret after a key name, IP address | Anywhere, including free text and decoded bodies |
| opaque high-entropy strings | Anywhere |
| config categories (regex, optional checksum) | Anywhere |
| names, postal addresses | Not in free text (no NER), except in quotes after a key with `quoted_values = "hidden"` (see "Quoted values"); in structure by a category on a field, or by dropping fields and keys that are not allowed |
| anything nobody configured | Not caught |

`text = "rules-only"` is the strict mode: no original message text and no
fields in the output at all, only rule labels, services, levels and times.

## Quoted values

A name, an id or any value with no form a detector could see passes in
free text under a key nobody configured. `quoted_values = "hidden"`, in
`config.toml` or in a profile, closes the part of that gap a log writes in
quotes: a value in `"..."` or `'...'` after a key in the message text goes
as one piece. It is off by default (`"shown"`); the stricter of
`config.toml` and the profile applies, so a profile cannot undo the
config's `"hidden"`. Structured fields go by `allow` and categories as
before.

- **A key** is a letter or `_`, then letters, digits, `_`, `.` and `-`
  (`user.name`, `order-id`, `_x`), at the start of a line or after a space,
  a tab, `{`, `(`, `[` or `,`, and before `:` or `=` with only spaces or
  tabs between. The whole name is the key: in `user.name="..."` it is
  `user.name`, never `name`. `?` and `&` start no key, so the parameters of
  a query string are not quoted values; known secret and personal key
  names in a URL keep their protection (see "Built-in detectors", "Values
  a key names, bounded by the source").
- **A value** is quoted on one line, `\"`, `\'` and `\\` being escapes in
  it, and bounded by the source as a secret's value is: what a base64 or
  URL payload in it decodes to never moves its bounds. The search goes on
  after the closing quote, so in `note='text status="x" tail'` the pair
  `status="x"` is part of the value of `note`. An unquoted value, a quote
  that does not close on its line and an empty value (`""`) stay as
  written. A doubled quote, as SQL writes `'O''Brien'`, is not read as one
  value.
- **What a value becomes**, the first that applies:
  1. after a secret or personal key name, that detector's token, as
     without `quoted_values`;
  2. a value one detector takes whole, that detector's token:
     `contact="ivan@example.com"` gives an email token, and so does the
     base64 of an address, decoded whole;
  3. anything else, one `opaque` token: a value a detector takes only in
     part, a bare number, the requested key when no detector takes it
     whole (one that does writes it as `<key>`, as in any text), a mask
     such as `"xxx"` or `"null"`. `urd reveal` treats it as a credential.

  A secret's or a personal key's value that covers only part of a quoted
  value is taken into it: no tail of the quoted value stays in clear.
- **JSON.** A quoted JSON object or array alone (`data='{"user":"ivan"}'`)
  goes by paths, as JSON in text always does (see "Allow-list paths"),
  unless its key is a secret or personal name, which hides it whole.
- **`text_keys`** in a profile names keys, compared as written, case
  included, whose quoted values go to the detectors as without hiding:
  with `text_keys = ["status"]`, `status="shipped"` shows and
  `Status="shipped"` is a token. The secret and personal key names keep
  their detectors there; `urd profile check` warns about such a name in
  `text_keys`, and about `text_keys` while quoted values are shown.

`contains` and the `match:` line under a card search the sanitized text:
they find a hidden value by its token, never by the value.

## Detectors

Character classes in detector patterns are Unicode classes (`\p{L}`), not
ASCII ranges: an email address with a Cyrillic letter in the domain is legal
(IDN), and an ASCII-only class would let the whole address through. Digits
need no such care: step 1 has already turned every decimal digit into ASCII,
so patterns use ASCII digits (`[0-9]`, or `\d` with Unicode off), and
canonical forms and checksums see the same digits the patterns matched.
`char::to_digit(10)` knows ASCII only, which is one more reason to convert in
step 1 and not in each category.

### Built-in detectors

In priority order; credentials come first because they hold the shapes of
other categories (`postgres://u:p@host` holds something like an email):

| # | Category | Matches | Token covers | Canonical form |
|---|---|---|---|---|
| 1 | `jwt` | three base64url segments, the first starting with `eyJ` | the whole JWT | none |
| 2 | `bearer` | `bearer` or `basic`, spaces, a value of 16 characters or more | the value; the word stays | none |
| 3 | `connection` | a URL with a password in its userinfo, the user possibly empty (`redis://:pass@host`) | `user:pass@host`; scheme and path stay | none |
| 4 | `secret` | a value after a secret key name and `=` or `:` (see below) | the value; the key stays | none |
| 5 | `person` | a value after a personal key name and `=` or `:` (see below) | the value, inside its quotes whole; the key stays | lower case, words apart by one space |
| 6 | `email` | Unicode letters and digits around `@` and a dotted domain | the address | lower case |
| 7 | `iban` | an IBAN, grouped by spaces or not, passing mod 97 | the IBAN | upper case, letters and digits |
| 8 | `card` | 13 to 19 digits, plain or grouped by spaces or dashes, passing Luhn and fitting a card scheme (see below) | the number | digits |
| 9 | `phone` | see below; bare digits never | the number | E.164 when parsed, else digits |
| 10 | `ip` | IPv4 (four octets up to 255) or IPv6 | the address | the standard text form, IPv6 compressed |
| 11 | config categories, in file order | their regex and checksum | the group `value`, else the match | their `canonical` |
| 12 | `opaque` | a UUID; a dump of 16 bytes or more as hex pairs apart (`05 00 8C 05 ...`); or a run of `[A-Za-z0-9+/:@_-]` with up to two `=` at the end: a run that is base64 is judged whole, any other in parts between `/`, `:` and `@` (see below); a run or part qualifies with 20 characters or more, not all digits, not a name of words and numbers (see below), hex only with Shannon entropy of 3.0 or more, else a digit and a letter and entropy of 3.5 or more | the run, the part or the dump | none |

- **Card.** One long number in ten passes Luhn by chance, so a 16-digit
  device or document id would often read as a card. A card also has to
  fit a scheme by its first digits and length (ISO/IEC 7812: the first
  digit is the industry, and only 1 to 6 issue cards): `1` of 15 digits
  (UATP); `2` of 16 to 19 (Mastercard 2-series, Mir); `34` or `37` of 15
  (American Express); `30`, `36`, `38`, `39` of 14 to 19 (Diners Club);
  `35` of 16 to 19 (JCB); `4` of 13, 16 or 19 (Visa); `51` to `55` of 16
  (Mastercard); `50`, `56` to `59` of 13 to 19 (Maestro); `6` of 13 to 19
  (Discover, UnionPay, Maestro, RuPay). The cost: a card of a scheme
  outside this list, such as a fuel card starting with `7`, is not found
  by its form; under a secret or personal key it is hidden all the same.
- **Phone.** A number with `+` that `phonenumber` finds valid, needing no
  region; or a number in a phone shape: groups `(3) 3-2-2`, `(3) 3-4`,
  `3 3 4`, `3-3-4`, `3.3.4`, `3 3 2 2` or `3-3-2-2` with one separator kind,
  optionally after one digit and a separator; or, with `phone_region`, a
  number starting with the region's national prefix that `phonenumber` finds
  valid for the region. Detection never depends on `phone_region`; the
  region only improves the canonical form. `1042-7-418-0001` has no phone
  shape and is not a phone.
- **Secret key names.** A key, lower-cased and without `_` and `-`, names a
  secret when it ends with `password`, `passwd`, `pwd`, `secret`, `token`,
  `apikey`, `accesskey`, `secretkey`, `privatekey`, `passphrase` or
  `credentials` (`db_password`, `refresh_token`, `aws_secret_access_key`,
  `x-api-key`; not `token_count` or `password_changed_at`), or is one of the
  headers `authorization`, `cookie`, `set-cookie`. In free text only keys
  are searched and each value is read apart, so the value of `url` never
  swallows a `token=` inside it. A quoted value goes whole, a passphrase
  of several words included; an unquoted header's value runs to the end
  of the line, so a second cookie is not left in clear, and any other
  unquoted value to the next space or separator.
  `Authorization: Bearer` and `Basic` stay with the `bearer` detector. In a
  tree, see "No exemptions per field". The cost: `PWD=/home/user` becomes a
  token too.
- **Values a key names, bounded by the source.** After a secret or a
  personal key name, the value is bounded by the text as the log wrote
  it, before any decoding: a value in `"..."` or `'...'` runs to its own
  quote on the same line, `\"`, `\'` and `\\` being escapes inside it.
  What decoding makes of the value never moves its bounds: a quote, a
  backslash or a line break that a base64 or URL payload decodes to stays
  inside the value. So `password="<base64>"`, `operatorName: <base64>`,
  `?user=x&password=Ivan%20Petrov&mode=read` and `password: "a\"b c"`
  each hide the whole value, payload, tail and escapes included, as one
  token of the key's category, while the other parameters stay readable.
  A value decoded to JSON is the key's value too, not structure for
  `allow`. A value whose decoded place in the text cannot be found takes
  the whole text it was decoded with into one `opaque` token, a
  credential to `urd reveal`: that text may hold the values of several
  keys, and the category of none of them may stand for a secret among
  them.
- **Personal key names.** A name, a personal id or a birth date has no
  form a detector could see; only the key in front of it tells. A key,
  lower-cased and without `_` and `-`, is personal when it is `address`
  (whole only: inside a longer name it means something else, `ipAddress`),
  or when the key up to the end of one of its words (parted by `_`, `-`
  and camel case) ends with one of the built-in endings, which name
  personal data in any system:
  - names: `firstname`, `lastname`, `middlename`, `surname`, `fullname`,
    `givenname`, `familyname`, `personname`, `person`;
  - names of a person by role, where the role says whose name it is:
    `customername`, `clientname`, `payername`, `recipientname`,
    `buyername`, `cashiername`, `operatorname`, `cardholdername`,
    `holdername`;
  - dates, documents and citizenship: `birthdate`, `dateofbirth`,
    `birthday`, `passport`, `passportnumber`, `citizenship`;
  - addresses: `postaladdress`, `homeaddress`, `deliveryaddress`,
    `shippingaddress`, `billingaddress`, `buyeraddress`, `street`

  (`customerLastName`, `orderDeliveryAddress`, `customerLastNameOld`).
  Bare `name` and `user` are not: they are as often a product or an
  organization. Keys whose meaning depends on the system go in
  `config.toml`: `person_keys` for whole keys, such as a role that in one
  system holds a person's name and in another a login (`operator`);
  `person_key_endings` for endings, such as a national id (`ssn` then
  also hides `payerSsnToCheck`). A value in quotes is
  taken whole, so a name of several words is one token; an unquoted one
  runs to `,`, `;`, `&`, the next `key:` or `key=`, or the end of the line,
  so `headPerson: Byron Ada King` goes whole too, and an unquoted address
  with commas goes only up to its first comma. In a tree, a scalar under
  such a key is a `person` token even on an allowed path, as with secret
  keys. A match that is no person's (`billingAddress` of a company) costs
  readability only. The category is `contact`: `urd reveal` shows it
  without `--credential`.
- **Unset values** are no secrets: a whole value of `null`, `none`,
  `undefined`, `nil`, the empty string, `<redacted>`, or only `*`, `x` or
  U+2022, in any case, stays as it is. Tokens for them would only join every
  `password=null` into one "secret". `nullable_hunter2` is a secret.
- **Opaque parts.** Paths and image references split at `/`, `:` and `@`
  (`registry/team/app:1.4@sha256:<opaque:...>`,
  `/var/lib/kubelet/pods/<opaque:...>/volumes`), so they stay readable and
  only their hashes go. A run that is base64 is judged whole, since its
  pieces would be short enough to pass, and the model decodes base64 pieces
  too; a run with two names between its `/` (see below) is a path all the
  same, as `api/v1/orders/1042/items` is valid base64 by its length alone. Runs are never split at `-`: UUIDs, base64url and many hashes hold
  dashes. A name of words and numbers is not opaque: split at `-` and `_`,
  every part is digits, or words followed by digits, with one word at
  least; a word is an optional capital and three or more lower-case
  letters (`http-nio-8080-exec-10`, `orderEventsConsumerWorker7`). A name
  Kubernetes generated is one too: such a name with five random characters
  of the Kubernetes alphabet (`bcdfghjklmnpqrstvwxz2456789`) after `-`, and
  before them, optionally, a template hash of 6 to 10 characters in it
  (`api-7d9f8b6c5d-x7k2p`, `sync-job-29409840-x7k2p`), so a pod can be
  matched with what kubectl and CI print. Random strings change case too
  often and too unevenly for that. The rule is
  universal by a test, not by a sample: of uniform random strings
  (base64, base64url, hex, alphanumeric, 20 to 64 characters) and of
  secrets in the shapes they come in (vendor prefixes such as `sk_live_`
  and `ghp_`, an AWS key id, a word joined to a random part), at most 1 in
  10 000 may pass as a name; measured, at most 5 in 100 000. The
  Kubernetes form is a narrow rule for the names of one public platform;
  on the same test, 200 000 strings of each shape, it let none more pass:
  a measurement on that sample, not a proof. A random identifier that
  carries no secret, such as a Kubernetes pod suffix, may pass and is
  readable then.
- **Hex dumps.** A dump of bytes as hex pairs apart, 16 bytes or more
  (`Data: 05 00 8C ...`), goes whole as `opaque`: it often repeats a
  document byte by byte, a name included, and no detector can see inside.
  Shorter runs (a MAC address, `01 02 03`) stay.
- **Escaped bytes.** Bytes written as `\320\234` (protobuf text) or
  `\xd0\x9c` (C) are decoded before detection when they spell non-ASCII
  UTF-8, so an address or a phone written that way is found, and the model
  reads the text instead of escapes. Each run of adjacent escapes is
  judged apart, so a binary field such as a signature does not keep the
  name next to it escaped. A run of ASCII bytes alone (`C:\123`) and a run
  that is not UTF-8 stay as written.
- **IP.** Internal addresses become tokens too, and so do version numbers
  of four parts up to 255; both cost readability only, and the links stay.
- **Overlaps.** A match inside one of higher priority is dropped. A match
  that overlaps one only partly is merged with it into one token of the
  higher category over the joined string, so no tail of either is left in
  clear; the header counts such merges.
- **The requested key.** A match whose canonical value equals the canonical
  value of the key under the same category is written as `<key>` (see "The
  requested key").
- **Forged tokens** are escaped before detection by syntax, not by the
  known categories: `<name:hex12>` and `<name:hex16>` for any category name
  (`[a-z][a-z0-9_]{0,31}`, in any case), `<key>` and `<invalid>`.
- **Turned off** categories (`disable`) are not searched; `opaque` cannot be
  turned off.

## Checksum primitives

The core ships algorithms, not national identifiers. A config category picks
one:

- `luhn`;
- `mod97`: ISO 7064 mod 97-10 as IBAN uses it: letters and digits, the
  first four moved to the end, letters counted as 10 to 35, remainder 1;
- `weighted`: a list of steps, one per check position. A step multiplies
  the digits from the first by its `weights`, takes the sum modulo
  `modulus`, maps it through `remap`, and compares it with the number at
  digit `at` (counted from 0). A later step may weigh the check digits of an
  earlier one. The number is as wide as the largest value the step can give
  after `remap`: one digit for modulus 11 with `remap = { 10 = 0 }`, two for
  modulus 101 with `remap = { 100 = 0 }`.

```toml
# A 12-digit ID with two check digits, the second weighing the first.
checksum = { weighted = [
  { weights = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 10 },
  { weights = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 11 },
] }

# An 11-digit ID whose last two digits are one check number.
checksum = { weighted = [
  { weights = [9, 8, 7, 6, 5, 4, 3, 2, 1], modulus = 101, remap = { 100 = 0 }, at = 9 },
] }
```

This covers most national ID schemes with numeric check digits; a check
position that is not a digit (`X` in ISBN-10) cannot be expressed.

A checksum works on the digits of the value (`mod97` on its letters and
digits), whatever its `canonical`. The
value is the named group `value` of the category's regex when it has one,
else the whole match: `regex = 'TAX\s*(?P<value>\d{10})'` requires the word
nearby, and only the number is checked, canonicalized and tokenized, so
`TAX 7707083893` and `7707083893` give one token. A match with fewer digits
than a step needs fails the checksum.

At load, `remap` keys must be below `modulus` (a sum modulo 101 is never
101), weights must not reach their own check position, and when the longest
match of the regex can be found, the check number must fit in it.

A match that fails its check is not the end of the search, for every
category with a check (card, IBAN, a phone number that must parse, config
categories with a checksum): a greedy regex may have taken a group of
digits that is not part of the value (`1111 4539 1488 0343 6467`,
`22222222 +49 30 90182736 222222222`). The search then tries candidates
that start at each group boundary inside the failed match (a group is a
run of letters and digits; a phone with `+` starts only at a `+`) and end
at group boundaries, longest first, up to 32 groups from the start, and
goes on after the failed match or the candidate it took. The limit keeps
the work linear for a regex without a length limit; `urd profile check`
warns about a checksum over such a value.

Identifiers of any particular country are described in the user's config,
never in this repository.

## Deny by default

Leaks come less from known fields than from free text: a service logs a whole
request body as JSON. Therefore fields pass only if allowed, JSON inside text
is parsed and filtered by allowed keys, and anything unrecognized and
high-entropy becomes opaque. When unsure, replace.

## Decoding candidates

Every run of 8 or more base64 characters (6 decoded bytes, `a@b.co`) is tried.
The threshold sits far below the opaque detector's 20 characters on purpose:
`+79135551234` is 16 characters in base64.

- **Decodes to printable UTF-8** (at least 90% printable characters) **that
  says something**: it is a candidate. Output shows its decoded tree after
  the allowlist and detectors, never the original. Saying something means
  at least half of the characters other than spaces are letters or digits,
  or the text decodes further (JSON, another layer), or it sits at the depth
  limit. An upper-case word that decodes to printable noise (`ICVAISNA` is
  ` %@!#@`) stays the word; everything the detectors look for is mostly
  letters and digits and passes.
- **Decodes to binary bytes:** it is not a candidate and stays text for the
  ordinary detectors. `NullPointerException` and `OrderServiceImpl` are valid
  base64 that decodes to binary bytes, and they pass as they are; a long
  binary blob (binary protobuf without a schema, an archive) is caught by the
  opaque detector by length and entropy and becomes `<opaque>` whole. The
  printable runs inside the bytes (as `strings` finds them) only feed the
  counts in the header, never the decision what to output.
- **Still decodable at depth 3:** a string that decodes to printable text
  after three layers becomes `<opaque>`; no deeper layer is tried.
- High-entropy strings of 20 characters and more still become `<opaque>`
  (see "Tokens"), whatever they decode to.

Measured on 28 000 messages of 43 services over seven days (count only, no
values read): of about 600 000 runs of 6 to 11 decoded bytes, none decoded to
printable text, although random bytes would have given about 600, because
identifiers made of letters decode to invalid UTF-8; printable results of any
length were three distinct values, none with a detected value inside. So the
low threshold costs no readability, and replacing a candidate by its decoded
form does not turn ordinary words into garbage. Turning every binary result into
`<opaque>` was rejected by the same count: runs with digits and both cases
alone gave about 28 000 occurrences the entropy rule does not catch, mostly
short identifiers in three fields; whether such a field may pass is the
allow-list's question, not a global rule's.

The forms accepted, decoded by the `base64` and `percent-encoding` crates
under the rules above:

- **base64:** the standard or the URL-safe alphabet, never both in one run;
  padded or not, and when padded, to a multiple of 4; trailing bits must be
  zero. A run is tried only as a whole token, the way logs carry base64:
  after the start of the text, a space, a quote, a bracket, `=`, `:`, `,`,
  `&` or `;`, and before the same or a full stop that ends a sentence. A run
  cut out of a compound word is never tried: after or before `.` inside a
  word, `@`, `-` or `/`, it is part of an email, a domain, a dotted name or
  a path, and the email reaches its detector whole. One exception is a URL
  path segment of base64url (`[A-Za-z0-9_-]`, after `/`, before `/`, `?`,
  `#` or the end of the URL), as unsubscribe and reset links carry an
  address; ordinary segments decode to noise or bytes and stay text.
- **URL encoding:** a stretch without whitespace, quotes or brackets holding
  at least one `%XX`. Every `%` in it must start a valid `%XX`, and the bytes
  must be UTF-8; otherwise the whole stretch is `<opaque>`, never partly
  decoded. `+` stays `+`: this is percent-encoding, not
  `application/x-www-form-urlencoded`, and reading `+` as a space would
  break base64 inside it.
- **JSON string escapes:** a piece of text outside JSON that holds `\"` or
  `\uXXXX` is unescaped as a whole; other backslashes stay, so Windows paths
  are untouched. Escapes inside a JSON string belong to that string and are
  not a layer.

## Composite formats

A format made of several encoded parts is recognized before its parts are
decoded, so detectors see it whole rather than as pieces, and recognition
runs again on every decoded representation (a JWT inside URL encoding,
base64 or a JSON string is found). Recognition only keeps the structure; it
does not decide sensitivity, does not check signatures and does not limit
algorithms.

- **JWT** (JWS compact form): three base64url segments joined by `.`, the
  first decoding to a JSON object with an `alg` key. It is one layer; its
  parts are the header and payload as JSON trees and the signature as
  `<opaque>`. A part that does not decode is `<opaque>` too, and the object
  stays a JWT: an empty signature (`alg: none`), a damaged payload or
  signature does not lose the classification. The sanitizer replaces the
  whole JWT with one token and never shows its parts.
- **Basic credentials:** the word `basic` (in any case) and spaces before a
  base64 run, as in an `Authorization` header. Decoding would turn
  `dXNlcjpwYXNz` into `user:pass`, which no category catches; so the run is
  one layer, kept with its original, and the sanitizer replaces it with one
  `bearer` token, the same token the text detector gives it.

No other composite format is recognized until one is needed; JWE is not.

## Limits

Decoding one message text, or the fields of one message, stops at depth 3,
10 000 nodes, or 1 MiB of work, counting decoded bytes and the bytes read by
attempts to parse JSON. Past a limit, everything still to be decoded becomes
`<opaque>`: running out never passes a raw payload on.

## Allow-list paths

A path names a structured field or a key inside decoded JSON: `user_agent`,
`body.items[].sku`. Dictionaries keyed by values (IDs, logins, dates) cannot
be listed key by key, so a segment may be `*`:

```toml
allow = ["body.limits.*.used", "body.limits.*.max"]
```

`*` matches any key. The key itself is pseudonymized like a value: a detector
category if one matches, otherwise `<opaque:hex12>`; it is never printed as a
name. Values beneath it pass only through paths listed under `*`.

A path allows a scalar only. A path that leads to an object or an array
(without `[]`) shows it empty with the count of what it hides, and the
header counts it: allowing `body` would let through every name and address
under it, including fields a service adds tomorrow, with their keys printed
as names. There is no `**` in v1, on purpose; listing leaves is helped by
tools instead (`xtask sample --sanitize` prints the fields it meets, and
`urd profile explain` will print the paths of a fixture as a draft). A key
taken by a literal part of a path is printed as the name written in the
profile; no other key reaches output as a name. What no path allows is
dropped and counted per object, so output can say how much is hidden.

JSON inside a message's text has no name of its own. It gets one from the
`root` of the rule that applies to the message, the first that matches as
the engine takes it (also when its event finds no row), else from the
profile's `[[json_root]]` for the message's service. A message of an
expansion fetch takes only an expansion rule (`bind = "expand"`); when the
first rule it matches is another, the service's root names it. The row,
the card and the services section so read the JSON under one name:

```toml
[[json_root]]
service = "checkout"
root = "body"
```

Paths into it start with that name (`body.order.id`). Without a root no
path reaches it, and each object shows empty with its count; the text around
it is sanitized as usual.

The two names must agree: a rule with a `root` that can match a message of
a service with a `[[json_root]]` (the rule names that service, or none)
gives the same name, or the profile is refused at load. With two names a
category written under one would not protect the value a rule reads under
the other, and a row would show it open. A rule without `root` reads
structured fields only, whatever the service's `[[json_root]]`.

A field name may hold dots itself (`demo.order.id` is one flat field of an
OpenTelemetry record), and paths have no escaping. So at every level a path
takes the longest existing key: `demo.order.id` is looked up as one key
first, then as `demo.order` -> `id`, then as `demo` -> `order` -> `id`. When
a shorter key also exists, the longest still wins and the header counts the
ambiguity. The engine (`fields.<group> = { field }`) and the sanitizer
follow paths with one matcher (`urdr-config`, `path.rs`), so a path names
the same field for both; neither goes into a JWT or Basic credentials,
which are replaced whole. They differ only in what they take: the engine
needs one value and takes the first JSON in the text, the sanitizer applies
paths to every JSON in it. Fields named in `search` and `expand` are not
paths: the backend reads them by its own rules. In the
prototype's fixtures 27 top-level field names and the 16 keys of one JSON
dictionary looked like values.

## The requested key

A long numeric key can pass a checksum by chance. In the prototype's fixtures
the key of one file in two passed Luhn and occurred about 100 times in some 20
places, each of which would have become a `<card:...>` token. So a detector
match whose canonical value equals the canonical value of the requested key is
written as `<key>`. This tells the model nothing new: it sent the key. In a
profile with `key_category` the model never had the value, so its occurrences
are written as the key's token, the one the header shows.

## No exemptions per field

A field cannot be marked as not sensitive to switch detectors off: a card
number that lands in such a field would pass in clear, and the mark would be
the hole. Detectors run on allowed fields too. A false positive costs
readability only: an ID shown as a token still links across messages.

For the same reason a value under a secret key name (see "Built-in
detectors") becomes a `secret` token even on an allowed path: in decoded
JSON the detector sees `hunter2` alone, without the `password` key that
the text pattern needs, and an allow rule such as `body.*` would let it
through.

## Schema-described payloads

Services often log protobuf messages in text format (`name: value` lines,
nested braces), Avro records or TLV structures (tag, length, value). In the
prototype's fixtures protobuf text carried most of the structured data, phone
numbers and emails included. Guessing structure from `name: value` lines is
unreliable: nesting, repeated fields and multi-line strings shift values to
the wrong names, so an allow-list built on that guess can pass a value under
the wrong field. Structure therefore comes only from a schema given in config
and loaded at run time; a new message type never needs a rebuild.

### Schemas

- protobuf: `.proto` files with import paths, compiled at start (`protox`,
  pure Rust, no `protoc`), or a compiled descriptor set. Each schema entry has
  a name and its own descriptor pool, so two versions of one schema with the
  same full type names can coexist.

  ```toml
  [[schema.proto]]
  name = "shop-v2"
  files = ["shop/v2/order.proto"]
  include = ["/srv/schemas"]

  [[schema.proto]]
  name = "shop-v1"
  descriptor_set = "/srv/schemas/shop-v1.binpb"
  ```

- TLV has no standard schema language, so its schema is a framing and a tag
  dictionary:

  ```toml
  [[schema.tlv]]
  name = "shop-doc"
  tag = { bytes = 2, order = "le" }      # or tag = "ber"
  length = { bytes = 2, order = "le" }

  [schema.tlv.tags]
  100 = { name = "buyer_contact", type = "string", category = "phone" }
  101 = { name = "items", container = true }
  102 = { name = "total", type = "uint", scale = 2 }
  ```

  Value types: strings with an encoding, signed and unsigned integers in
  either byte order, bytes, time, fixed-point numbers, containers holding
  nested TLV.
- Avro (`.avsc` files, a schema registry): v1.x.

### Binding

The type of a payload is never guessed. Only the top level needs one: nested
blocks take theirs from the schema, and `Any` names its own. The profile rule
that matches the log message names the type, fixed or captured from the text:

```toml
[[rule]]
service = "order-api"
match = '(?s)^Order parsed\. Order: (?P<kind>\w+) \{(?P<payload>.*)\}'
schema = ["shop-v2", "shop-v1"]   # tried in order
type = "shop.v1.Order"            # or "{type}" with a group named type
encoding = "text"                 # "text", "base64" or "hex"
```

The `payload` group bounds the payload; in text format it holds the fields
without the outer braces, since the format's top level has none. A captured
name is looked up in the schema: a full name exactly, a short name only if no
other type has it. `urd profile check` verifies fixed names against the
schema.

Guessing by field names is rejected: short messages fit dozens of types, a
field from another schema version breaks the match, and a wrong type that
happens to fit puts values under the wrong names. Binary protobuf has no names
to guess from at all. A payload no rule binds stays free text: detectors run
over it and nothing is allowed by structure.

### Decoding

- protobuf text, multi-line or single-line (one format, only whitespace
  differs), with `prost-reflect` and its `text-format` feature;
- protobuf binary in base64 or hex, with `prost-reflect`;
- TLV in the three forms a log can carry: a binary payload in hex or base64,
  decoded with the framing; JSON or fields keyed by tag numbers, where the
  dictionary names the keys, so allow-lists use those names instead of `*`;
  and text a service already rendered as `tag: value` lines, which profile
  rules extract and the dictionary names.

Every decoder yields the same tree of names, types and values, so allow-list
paths, field categories and the `<key>` rule work the same on all of them.

### When a payload does not parse

- A text payload stays free text with detectors and is counted in the header
  as `proto-unparsed`. A truncated line, another schema version and an unknown
  field all end up here, so the count shows when config and services drift
  apart. Whether `prost-reflect` rejects unknown fields in text is checked by
  the first test; a lenient parser of our own is written only if the count
  shows up in practice.
- A binary payload is replaced as a whole with `<opaque:hex12>` and counted:
  text detectors see nothing in it.
- An unknown field of binary protobuf, like an unknown TLV tag, keeps its
  number, which is not data, and loses its value.

### Categories and paths

Any structured field can have a category, in every format. This lives in
`config.toml` and in profiles, not in options inside `.proto`, because the
schemas belong to the services. A category of a schema type is a fact about
the schema, true for every profile that sees the type, so it belongs in
`config.toml`; a profile adds its own (see "Configuration"). Paths start
with the full type name, or with the schema name for TLV, where the tag
dictionary can also carry the category:

```toml
[categories]
"shop.v1.Order.buyer.phone" = "phone"
"shop.v1.Order.buyer.name" = "name"
```

Allow-list paths have the same form: `shop.v1.Order.items[].sku`. A category
on a field covers names and postal addresses wherever they have structure.
A path with a category lets its field through as a token of that category,
even when no allow path names it. An object or array under such a path is
one token over its canonical JSON (keys sorted, decoded layers opened): two
rows with one address show the same token, and neither keys nor structure
come out. Where parts must link on their own (the same city), the profile
gives the leaves categories.

## Configuration

Built-in categories are on by default. `config.toml` adds categories of its
own, categories of fields, the strictest text mode and whether quoted values
are hidden; a profile holds its allow list (`allow`), may add categories of
fields and may choose a text mode and hide quoted values.

```toml
phone_region = "DE"          # for numbers written without a country code
disable = ["iban"]           # built-in categories turned off
text = "rules-only"          # the floor: a profile can be stricter, never looser
quoted_values = "hidden"     # quoted values in text go as tokens; no profile undoes it
audit_log = "/var/log/urdr/audit.jsonl"  # default: urdr/audit.jsonl in the state directory
person_keys = ["courier"]        # whole key names whose values are a person's
person_key_endings = ["nickname"]  # endings of such names, beyond the built-in ones

[categories]
"shop.v1.Order.buyer.name" = "name"

[[category]]
name = "tax_id"
regex = 'TAX\s*(?P<value>\d{10})'
checksum = { weighted = [
  { weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 9 },
] }
canonical = "digits"

[[category]]
name = "name"
canonical = "lower"

[[category]]
name = "phone_local"
regex = '\b0\d{9}\b'
canonical = "digits"
class = "contact"
```

- **Turning a built-in category off** takes an explicit line in `disable`,
  and an unknown name there is an error: a typo must not silently drop
  protection or silently keep it. `opaque` cannot be turned off: it is the
  last net for values nobody configured. `key` is a rule, not a detector,
  and cannot be listed. Categories turned off are shown by
  `urd profile check` and warned about at start.
- **Categories of fields** from `config.toml` and from the profile apply
  together. A profile can add a category but not change one: a path the
  config gives one category and the profile another is an error. A second
  profile that allows a field with a name and forgets its category would
  otherwise show the name in clear, since detectors do not catch names.
- **Text mode:** `"full"` (the default) or `"rules-only"`. The stricter of
  `config.toml` and the profile applies; a profile asking for `"full"` under
  a `"rules-only"` config gets `"rules-only"` and a warning from
  `urd profile check`.
- **Quoted values:** `"shown"` (the default) or `"hidden"`. The stricter of
  `config.toml` and the profile applies; a profile asking for `"shown"`
  under a `"hidden"` config gets `"hidden"` and a warning from
  `urd profile check` (see "Quoted values").
- **Names.** A category name is a lower-case letter, then up to 31
  lower-case letters, digits or `_`: it is printed in tokens. The names of
  built-in categories (`email`, `phone`, `card`, `iban`, `jwt`, `bearer`,
  `connection`, `secret`, `person`, `ip`, `opaque`) and the marks the output writes (`key`, `invalid`,
  `start`, `omitted`) are reserved. The list of built-in names is part of the stability
  promise: a new built-in category arrives only in a minor version, with a
  note in the changelog, and a config whose category takes its name then
  fails to load with a hint to rename it. Refusing to load is better than a
  detector replaced in silence.

A category without `regex` has no detector: it applies only where a path
names it (`[categories]`, a TLV tag). This is how names and postal addresses
in structured fields get tokens instead of being dropped. A path that names
a category nobody declared is an error.

`class` matters when a category is a profile's `key_category`: it decides how
the server asks a person for the key (mcp.md, "Sensitive keys"). `contact`
is plain contact data, asked in a dialog; `credential` is a secret or a
payment detail, asked only on a server page. Built-in classes are fixed:
email, phone, person and IP address are `contact`; card number, IBAN, JWT, bearer
token, connection string and secret are `credential`. A config category is `credential` unless
it says otherwise, so a doubt closes the cheaper path.

## Check: the canary fixture

A fixture with planted values of every category and a test that runs every
tool over it and fails if any planted value appears in any output, including
error texts. It covers:

- encoded values (URL, escaped JSON, base64, nested), and a value encoded
  four times, which must come out as `<opaque>`, neither the value nor any
  of its encoded forms;
- `text = "rules-only"`: not a single data block in the output;
- spelling variants of one value, which must give one token;
- hidden characters inside values: zero-width, bidi, also URL-encoded;
- homoglyphs and digits of other scripts (full-width, Arabic-Indic,
  Devanagari);
- injected instructions in fields that end up in rule labels, and names in
  untyped groups;
- forged tokens in source text, including full-width angle brackets;
- a handle of another session;
- urdr's own logs, next to tool output and error texts.

The fixture lives in `fixtures/canary/`: `fixture.jsonl`, a profile and its
`rules-only` twin, and `planted.toml`, the list the test checks. The test
(`crates/urdr/tests/canary.rs`) runs every CLI command over both profiles,
the `contains` filter with every planted value (it must match nothing, or
the filter is an oracle), and requests that fail with a planted value in
an argument. From every planted value it derives the forms that must not
appear: the value, its digits, URL and base64 encodings, JSON escapes, and
every layer of a nested encoding. Two limits are part of the design and
the test follows them: values of untyped groups are checked outside data
blocks only, since inside them they are free text, where names are not
detected; a homoglyph spelling gives a token of its own, not the token of
the ASCII value, since NFKC does not fold scripts into each other.

Until it passes, no production environment is connected.
