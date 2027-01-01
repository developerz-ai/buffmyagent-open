# Trust on the helper

What the helper trusts, what it refuses, and what it cannot protect against. The code is `crates/bma-approval`. The cloud sidecar's side is [The managed vault](#the-managed-vault).

## The rule

A gated call runs on the helper only with an approval the helper can check itself. The cloud relays approvals; it cannot make one.

| Trust root | Where it lives | Who can change it |
|---|---|---|
| Approver keys (pins) | `pins.json` in the enrolment's state directory, sealed with an HMAC under a key in the OS keystore, mode 0600 | Pairing, a signature by a key already pinned, or a person at the machine (`buffmyagent approvers`) |
| The gate set | `gates.json`, sealed the same way | A `bma.gate-change.v1` signed by a pinned `high` key, a person at the machine (`buffmyagent gates`), or an unsigned config that only adds rules |
| Single use | `consumed.redb` | Written before a released request is sent; survives a restart. A record is dropped once its life is over, and what it covered stays spent if the clock goes back |
| Item versions | `consumed.redb` | The highest version of each private-vault item opened on this helper, once its writer's signature checked out. An older version never opens again, whatever the cloud says is current |
| Local marks, team switch | `local.json`, `grants.json`, sealed and anchored the same way | A person at the machine, with the daemon stopped (`buffmyagent local`, `buffmyagent egress grants`) |
| The release key | Compiled into the program ([release/keys/root.pub](../release/keys/root.pub); there is none yet) | Nobody. What it stands behind: [install.md](install.md) |

A key the cloud names that the pin file does not hold counts as nothing. A cloud config that drops, narrows or lowers a rule is refused whole, and may only add rules one revision at a time. Every change is saved only if the set on disk is still the one it was computed from.

## What a rule can rely on

The helper reads some facts itself: the method, host and path it is about to send (host lowercased without a trailing dot; the path with escaped letters and digits decoded, dot segments removed and no trailing slash, and tested also with `%2F` read as a slash and with `;` parameters cut, since servers route those differently: a rule that matches any spelling gates). An SQL call the classifier said nothing about counts as class `unknown`, the SQL class from its own classifier, the MCP tool name, and the tags sealed into the secret item. The cloud relays the rest: a connection's tags and environment, the token kind, the project, values extracted from the body, taint, the OAuth client. A `GET`, `HEAD` or `OPTIONS` about to send a body is read as a write, and the executor refuses such an `http` call before the gate is asked.

The tool of an MCP call is read from the bytes about to be sent, whatever kind of connection sends them. A message whose tool cannot be read exactly is refused before the gate (`X_BROKER_REQUEST_INVALID`): a batch, a key given twice, a key in other letter case. On a connection that is not MCP a body is refused so only by a gate with a rule on a tool, and only when it may be a tool call. That is JSON that calls one, and also a text that is no JSON but starts like it, or with a comment, and holds `tools/call` in quotes, or an escape that hides what it stands for: some servers read such a text, and they differ in how. So under such a rule a document about MCP or a source file can be refused when it is sent bare. Any other body goes through, a form among them, because MCP over HTTP is JSON alone (`bma_exec::mcp_body`). A tool call with more than 1,024 members, in the message or in its `params`, is refused in the same way as too large (`body_size`), and on an MCP connection so is any message with as many. A rule of a sealed form may write into a tool call, but not which tool it calls (`X_SECRET_FORMAT_UNSUPPORTED`). A rule on a header's name holds for every spelling that reads the same: without case, and with every character that is no letter or digit read as `-`.

A gate with a rule on a tool also reads a body as the server does that decodes it: when the headers name an encoding the helper decodes itself (`gzip`, `deflate`, `br`), a decoded copy is read, at most 40 MiB of it. Such a gate refuses a body it cannot read as every server would (cause `body_encoding`, `body_size` past the 40 MiB): another encoding or several, a body that is not what its header says, a character set that hides ASCII, a header of the three a server reads a body by (`content-type`, `content-encoding`, `transfer-encoding`) that the secret writes. On an MCP connection a compressed body is refused whatever the rules are, on purpose: the call is sent without a `content-encoding`, so its server would not decode it. What is sent, and what an approval covers, are the bytes the caller gave (`bma_exec::body_encoding`).

A relayed fact can add a match and never remove one. But a rule that matches only on relayed facts holds only while the cloud relays them honestly: a compromised cloud can leave a `payments` tag off a connection. So each built-in rule keyed on a relayed fact has a sibling keyed on the sealed item's own tags (`payments`, `production`), which the cloud cannot change. Tag the secret, not only the connection, for a gate that holds against a compromised cloud.

A task scope bound to a client trusts the cloud's relay of which client made the call; one bound to a run is checked against the run in the signed request.

## Pairing

At enrolment the helper pins the passkey that approved it, and stores the default gate set. The browser and the terminal each show four words computed from the helper's identity and vault keys, the approver keys to be pinned, the gate set and the app origin. A person checks once that they match. If the control plane swapped a key during pairing, the words differ and the helper pins nothing. The helper pins only the app origin it was pointed at, and only keys of the person who approved.

A helper enrolled with `--code-file` has no one at the terminal, and its code was approved before its keys existed, so no approval can cover them. It pins nothing: ungated calls run, gated calls refuse until a phone is paired or a person pairs at the machine. It records that nobody compared the words, and vault sharing stays off until a person confirms them in the app.

The enrolment record (`enrolment.json`, sealed) also names the person who approved it: the helper's owner, whose calls it serves (`bma-egress`). A `--code-file` enrolment names nobody, so only the connections a person turned on at the machine (`buffmyagent egress grants on`) run until someone pairs here. A record written before the owner was kept still reads, and its owner is the first pairing pin that is not revoked. The record refuses fields it does not know, on purpose: a helper older than this change cannot read a record that names its owner, so going back to such a version needs `buffmyagent unenroll` and a new enrolment.

The words cover the helper's keys, the approver keys, the gate set, the org and the origin. They do not cover the helper id the server assigns. A cloud compromised at pairing could give this helper another helper's id, so a gate change signed for that other helper would also apply here. This is inside the limit above (web pairing trusts the page served at that moment); naming helpers by their identity key in gate-change statements closes it, and is a change to those statements' bytes.

Pairing from the web trusts the page served at that moment. It protects against a cloud compromised later, because the keys are pinned. Pairing a phone from the app also protects against a cloud compromised at pairing time, because the phone's key never comes from the cloud.

## When a matching call may run

| Rule level | Call | Enough |
|---|---|---|
| none matched | any | Runs at once, no prompt, no delay |
| `consent` | A client token, attended, `confirmed_by_user`, and the local set honours relayed consent | The relayed claim |
| `consent` | Anything else, and every agent token | A valid approval |
| `signed` | Any | A valid approval |

A valid approval is signed by enough distinct people (two devices of one person are one approver), each by a pinned key of a high enough tier, over the exact request the helper is about to send, before its expiry plus 120 seconds, never used before. Anything less is refused at once with `X_HELPER_APPROVAL_REFUSED` and a reason. The helper never waits: silence never approves.

## The limit of a `consent` rule

A `consent` rule trusts the cloud's relay of the `confirmed_by_user` flag. Against a compromised cloud, only `signed` rules and calls that need a proof hold: a compromised cloud could claim a person confirmed a call they never saw.

`buffmyagent gates strict on` makes the helper refuse relayed consent, so every matching call needs a signed approval. Whether this is the default for teams is an open product decision.

## A damaged trust file

A pin file that fails its MAC makes every gated call refuse, consent rows included, until a person runs `buffmyagent pair` or `buffmyagent approvers repair`. Ungated calls keep running. A gate file that fails its MAC makes every call need a `high` approval until a person sets the gates again.

The ledger anchors both files: it keeps the SHA-256 of the last copy the helper wrote. A deleted file, or an older copy sealed under the same key and put back, no longer matches and is treated as damaged. Deleting the ledger itself loses the anchors and the single-use records; the MAC key in the OS keystore is the root of all three.

## The extension

The Chrome extension runs the same broker and approval crates, built to WebAssembly (`crates/bma-core-wasm`, plan 104 slice 23). Its reduced capability set is declared by the core in `bma_broker::capability::EXTENSION` and published in `proto/capabilities.v1.json`; a call that needs anything outside it is refused with `X_HELPER_UNSUPPORTED` and `meta.capability`. A call is built, checked and judged by the code the helper uses (`bma_exec::call_build`, `bma_exec::gate_facts`): the same facts for a rule, the MCP tool of the body included, and the same 15 minute ceiling on how far ahead a request may expire. The approval check is `bma_approval::Gate::check`, over trust roots the extension passes in, with its consumed-nonce store as the ledger. That store must outlive a restart of the browser and an update of the extension, and the extension says so when it builds the core; otherwise every call with an approval is refused. A task-scope proof is refused there until that store can count uses.

**Honest limit.** Without address pinning and redirect inspection, the extension's host binding rests on the core's exact-host check plus the browser's own optional host permission. That is two independent checks for the host, and none for the address behind it. The browser resolves the name; the core cannot see or screen the address it reaches. It refuses IP literal targets and internal names (`localhost`, `*.local`, `*.internal`, single labels, metadata names) before `fetch` is called, and refuses every redirect, which it cannot inspect.

**TLS there is the browser's.** The sidecar and the helper trust only the roots compiled into them. The browser also trusts the roots the system or a company's policy adds, so whoever can install a root on that machine can read what the extension sends, keys included. The row `tls_roots` of `proto/capabilities.v1.json` says which place is which, so a person can be told before a key is used from the browser.

**The service worker is inside the credential boundary.** The device key is a non-extractable WebCrypto key; item keys and secret values live in WebAssembly memory and are zeroed after the call, and the module exports no function that returns a key or a secret. One place is unavoidable: the browser's `fetch` takes its headers from JavaScript, so the core builds the `Headers` object inside the worker and the injected value exists there as a JavaScript string for the length of that call. A JavaScript string cannot be wiped. A secret is never written into a URL there: the browser keeps the address of every request in its timing records. So the worker holds secrets, briefly; pages, the popup, storage, logs and messages are outside the boundary and never see one.

## Local marks and the team switch

`local.json` (the connections a person marked as on their own network, with the exact hosts each may reach) and `grants.json` (the connections teammates may run on this PC) widen what the helper does, so they are kept like the pins: sealed with the enrolment's MAC key and anchored in the ledger. A file that is not sealed, fails its MAC, or is not the copy the helper last wrote (an older, wider copy put back) marks and grants nothing, and `doctor` says `unreadable`. Plain files written before this change are not migrated: they read as damaged, and the person runs `buffmyagent local add` and `buffmyagent egress grants on` again. The ledger has one writer, so these commands change the files only while the daemon is stopped.

`local add` and `egress grants on` also ask the person on the controlling terminal (`bma-cli`'s `cmd::confirm`); `local remove` and `egress grants off` only narrow and do not ask.

What these stop: an accident, a piped `yes`, an agent that follows the rules, the cloud (no message writes either file), and a process that writes the file instead of asking but cannot read the MAC key. What they do not stop: a process of this user that can read the MAC key. Kept in the OS keystore, the keystore's own rules decide whether another program of the same user can read it; kept in `keys.bin`, the fallback when no keystore answers, any process of this user can read it and seal its own file. Nor do they stop an agent run until `105/12`'s sandbox denies runs the config directory and the keystore (a local MCP server is denied both already, on Linux, see the next section), or a program that answers the terminal question through a pseudo-terminal. The owner the team switch compares with is read from `enrolment.json`, else `pins.json`, and both are checked the same way: a changed file names nobody, so only the connections already granted run.

## A local MCP server and the person's keys

A stdio server is a program somebody else wrote, and the helper starts it with the person's own rights. On Linux it starts under rules it cannot leave (Landlock, and a filter for system calls), whether or not anybody asked for a sandbox. The code is `crates/bma-sandbox`; `crates/bma-mcphost/src/reach.rs` decides whether a server starts. How to keep one server closer than this, to its own folders or without a network, is in [sandbox.md](sandbox.md).

| Place | The server |
|---|---|
| The helper's settings, state and keys, the folder of its daemon's socket, and the workspaces of other jobs | nothing |
| Every hidden place of the home, what a hidden link there leads to, the named keys and sign-ins in it, also where a link among them leads | nothing |
| The folders with programs among the hidden ones (`~/.cargo/bin`, `~/.nvm/versions`, the browsers Playwright and Puppeteer download) | reads, but no token found inside (by its name, five folders deep, not among packages), and no browser profile beside them |
| The person's terminals, their local mail, `/tmp` and `/var/tmp` | nothing: it has a folder of its own for temporary files |
| Unix sockets, behind which another program would read a key for it | does not connect |
| The drives of Windows, where this Linux runs under it (WSL) | nothing: the person has another home there |
| Visible folders of the home, the network | as the person |

**Exceptions are the person's.** `buffmyagent stdio reach allow` opens one path or one socket for one server. It asks on the controlling terminal, says there what the exception costs and where the links in its path lead, and is kept in the sealed `stdio.json`. It is for the place the path led to when the person was asked. If the path leads elsewhere later, also when a link was made where nothing was, the exception opens nothing: a server that runs with it is stopped within a few seconds, a later start goes without it, and `stdio reach` says so and how to ask again. None opens the helper's own files.

**A link on the way to a closed place, or to a program on `PATH`, is followed to its end, and a server cannot replace it.** Not the one at `~/.bashrc`, not one further on, and not one that is a folder in between, even where the server may write beside it. What a hidden link in the home leads to is closed like the link, dotfiles kept in a visible folder too, and the programs behind it are opened for reading again. Left as they are: a place that holds the home itself, and one of another account, such as the system's. Links are looked for in the home, among the keys, on `PATH` and in the hidden folders whose files are run at sign-in or by a shell; one that lies deeper in another hidden folder is closed itself, and the place it leads to is not.

**A token in a folder with programs is told by its name** (`.env`, `credentials.json`, `id_rsa` and the like), down to five folders deep, and not among the packages in `node_modules`, `site-packages` and `dist-packages`, which hold thousands of published files. One that lies deeper, among packages, or under another name can be read there. A folder with more than 20,000 entries to look at is not opened.

**A link among the keys is looked through as well.** What `~/.ssh/work` leads to is closed like `~/.ssh` itself. Where such a place cannot be looked through (no right to read it or something in it, or more than 20,000 files), no server starts, and `buffmyagent stdio reach` and `status` name the link, the folder and the two ways on: take the link out, or open the place to the one server that may read it. A place opened that way is not looked through for that server, so what a link in there leads to is closed only when another rule closes it.

**Install scripts.** They stay off unless the person approved a pin with them, and a pin without them has an install of its own, never one in which a script has run, nor one from before the two were kept apart. With them, everything that runs a package's code while it is installed, an `npm` script or a python build, starts under the same rules as the server, with the exceptions of its connection and the folder of the install as its own. What the helper itself writes or reads in that folder goes through no link a script left there.

**Browsers.** Before Linux 7.1, full Chrome does not start in a server: it makes a Unix socket of its own to lock its profile, and the kernel cannot open that one alone. `chrome-headless-shell` makes none and starts without an exception. On some systems, Ubuntu for one, it also wants `--no-sandbox`, with these rules or without, because an ordinary program may not make the sandbox a browser keeps its pages in. That turns off the browser's own guard: a web page that breaks out of it can then do what the server can. `buffmyagent stdio reach allow <connection> --own-sockets` lets full Chrome start, and before Linux 7.1 opens every socket to that server, the agent that holds the person's keys too. The question and `stdio reach` say all of this for the browser servers they know by name. From Linux 7.1 on, a server may make and reach sockets in its own folders, and needs no exception for it.

**What stays open is agreed to once, and `status` says it every time.** Before Linux 6.12 a server can end another program of the person's, and the one that ends it when the helper is killed. Before Linux 7.1 an exception for one socket opens every socket. Where nothing holds (no Landlock, or macOS), a server starts only after the person said that servers may run unprotected. On Windows none starts yet, whatever was agreed to. That is said of a machine that holds nothing. On one that holds the rules, a key with a second name or a home that cannot be read stops every start, whatever was agreed to, and so does a trial of the rules that failed for want of memory, threads or open files.

**A `docker` server is held by Docker, not by these rules.** The flags of `docker run` are a closed list the helper writes, with no folder, device or socket of this machine among them, and no definition can add one. Its container reaches the network, and what listens there on this machine. A program that starts containers itself is held by the closed sockets; one that is allowed a socket can read everything, and the question says so.

**Not covered.** A copy of a key in a visible folder, shared memory another program leaves under a name in `/dev/shm` (python's `multiprocessing` makes no lock without that folder, so it stays open), a program that hands out keys over the machine's own network, and what the person runs later from a folder the server may write. No kernel keeps a server from changing the rights or the dates of a file it cannot read, or from learning that it exists. That the drives of Windows are closed under WSL comes from reading the source of WSL and of its kernel; it was not tried there.

## The managed vault

The managed vault is the default: we store the keys, and calls work at any hour with no unlock. Its wording, here and in every interface: "Encrypted, opened only to make your call, never shown to agents." The code is `crates/bma-vault/src/managed`, `crates/bma-keysvc`, `crates/bma-managed` and the routes of `bins/bma-sidecar`.

The threat-model row, as the contract writes it:

| | |
|---|---|
| What an attacker gets | Database or backup theft: nothing usable. App compromise: calls to already bound hosts until stopped, no stored values, but values typed into a page it serves while it lasts. Sidecar compromise: values used while it lasts. |

Why a stolen database is nothing usable: it holds envelopes, and the keys that open them are in the key store, wrapped by an org key, wrapped by a root key in a hardware-backed cloud key service outside our cluster.

Who can open a value: the sidecar only, in memory, for one call. The app, staff, the admin console, backups and the database role cannot. No route returns a value, there is no debug build, no shell in the image and no break-glass path. A person with root on the sidecar node could read values in use: that access is separate, two-person and logged outside the cluster.

| Rule | How it holds |
|---|---|
| A secret goes only to its bound hosts | Org, secret, version, hosts, ports and the injection are authenticated data of the envelope, and the executor enforces the copy inside the ciphertext. No route changes them: a new binding is the value entered again. The injection also says which route may send a value: the OAuth routes take only an item sealed with the injection `oauth_access_token`, as a connector's binding item or as a client secret, and the call routes refuse such an item. So a value sealed to go out as a bearer, a header or a database password is never posted to a token endpoint as a client secret, and a client secret is never sent as a bearer |
| A retired version opens nowhere | The key store, which only the sidecar and the keeper job write, holds one pointer per secret. Every replica reads it, conditionally, on every call (the sidecar reuses a pointer for 0 seconds), so from the pointer's swap every replica refuses the older envelope with `X_SECRET_REVOKED`, whatever the app says is current. The cost is one conditional read of the key store per call |
| No rollback | The pointer moves forward one version at a time and its retired keys are deleted. An older envelope, a restored database backup or a replayed candidate opens nothing |
| An entry seals once | Its nonce is a create-only object: a captured entry cannot be sealed again, for another version, or with other outer fields |
| A candidate the app gave up on never activates | `abandon` and `activate` are decided by one compare-and-swap on the pointer, on any replica |
| A value does not come back in a response | Responses are scanned for the value before they leave the sidecar, in exactly these forms: raw; as a web page writes it (`&`, `<`, `>` and the quotes as entities, by the encoders of Go, PHP, Python, Ruby, .NET, React, Handlebars, Mustache and XML); as a URL or a form field writes it (`encodeURIComponent`, `encodeURI`, `application/x-www-form-urlencoded` with `+` for a space, and the encoders of Go, Java, .NET, PHP and Python); base64 and base64url, padded or not, also inside a longer encoded text at any of the three byte alignments; hex, lower or upper case; percent-encoded, either only the bytes that are not unreserved or every byte, lower or upper case; every byte as a JSON `\u00XX` escape (text outside ASCII also as one `\uXXXX` per UTF-16 unit); and the string a JSON serializer writes: `\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`, other controls as `\u00XX`, `/` as it is or as `\/`, text outside ASCII as it is or as `\uXXXX`, and beyond that one of four sets written as `\uXXXX`, in lower or upper case hex: nothing more; U+2028 and U+2029 (Rails); those two and `<`, `>`, `&` (Go, and Rails with HTML entities escaped); those five and `=`, `'` (Gson). The page and URL forms are looked for when the secrets of a call have at most 16 KiB together. Of a Basic login the pair `user:password` is always looked for, and by itself what was sealed as a key: in `basic` the password, in `basic_pair` the user name, or both. The other half is no secret, and an answer may show it. Nothing else is scanned. A bound host that encodes the value any other way gets it past the scan: another set of escaped characters (.NET's default encoder also writes `"`, `+` and a backtick as `\uXXXX`), one letter escaped on its own (`\u0041`), hex digits of mixed case inside one value, an encoding of an encoding, compression or encryption of its own, or the value cut into pieces |
| A value leaves only as ciphertext to a listed extension | `release` wraps it to a device key the person listed at entry. Never for a secret tagged `prod`, `production`, `payments` or `deploy`, and never for one under signed gates: the two switches do not seal together, so a release is not a way around a gate |
| OAuth tokens | Sealed and refreshed inside the sidecar the same way. The app holds a reference. The secret a token set lives in has an id of its own kind (a version 8 UUID), which the vault's routes refuse with `X_SECRET_REFERENCE_INVALID`: the app can compute that id, and cannot seal, activate, abandon or destroy over it. A client secret under signed gates is refused (`X_HELPER_APPROVAL_REFUSED`): the token endpoint routes take no proof. For the same reason `refresh` and `forget` post a set's tokens only when the message carries the connector's binding item, it is the item the set was exchanged under, and it has no signed gates. A forgotten set is revoked at the revocation endpoint its exchange recorded (kept only when it is on the token endpoint's host and port), never at one named when forgetting: the `forget` message has no such field |
| Deleting an org | Destroys its key, which makes every backup of its envelopes unreadable. The key goes only in a call that itself walked every pointer of the org and found each one destroyed: the cursor the app hands back between calls says where the walk goes on and nothing else |

### Entry

The browser or the phone seals the value to the sidecar's entry key, whose certificate is signed by an offline root. Every native client (the phone, the companion, the helper) has that root compiled in and refuses to seal to a key whose certificate does not verify or is outside its dates, so a compromised app cannot hand them its own key.

A browser is different: the page runs code our app serves, so its check of the signature is only as good as that code, and a control plane compromised at the moment of entry could capture a value typed into the web page. It is never claimed away. People who want the stronger path enter secrets from the phone.

### Gates

By default consent and policy are decided by the app, so a compromised app could skip a gate toward an already bound host.

The opt-in is one switch per connection, "require my phone for dangerous calls, even from BuffMyAgent itself". The entry then carries the person's approver key fingerprints and the gate classes to enforce, and they become authenticated data of the envelope. With them set, the sidecar runs the same matcher and proof verifier as the helper, fed from the envelope instead of local files:

| | |
|---|---|
| Rules | One rule, below, for every sealed class this build knows. A sealed class it does not know gates every call, reads too |
| Signers | Only the sealed fingerprints. A public key arrives with the proof and counts only if its SHA-256 is sealed. A key the app names counts as nothing |
| Consent | The app's relayed consent is never enough for these classes |
| Refusal | `X_HELPER_APPROVAL_REFUSED` with the helper's reasons |
| Single use | A proof's nonce is a create-only object in the key store: spent on one replica, it is refused on every other. Its marker is kept until the proof's `exp` and 5 minutes more (the 120 seconds a proof is given past its expiry, and a margin for replicas whose clocks differ), and deleted by that stored `exp`, never by the object's date in the store |
| The request cannot lower it | The set is read from the opened envelope only. The message has no field for it |

The rule: with a signed class sealed, every call through the secret that is not provably a read needs a proof. It is the same for `payment`, `production_deploy` and `destroy_data`, and for every connector kind. The class names what the person meant to guard and is in the rule's id (`sealed.<class>.not-read`, `sealed.<class>.method-override`); it does not narrow the rule.

Provably a read means the executor read it so from what it is about to send, never from what the request says about the connection:

| What runs | A read when |
|---|---|
| An `http` call | Its method is `GET`, `HEAD` or `OPTIONS`, it sends no body, and it carries none of the headers `x-http-method-override`, `x-http-method` or `x-method-override`, which many servers read as the method. The names are compared as CGI, WSGI and PHP servers read them: without case, and with every character that is no letter or digit, such as `_`, read as `-`. A body on one of these methods never gets as far as the gate: the executor refuses it for every secret, gated or not (`X_BROKER_REQUEST_INVALID`, `body_shape`), since an upstream may act on it or read it as the start of the next request on a reused connection |
| A `sql` call | The executor's classifier reads the statement as `read` by the rules of a write connection, whatever mode the app's row gives the connection: a `SELECT` that calls a function is not a read, since the function may do anything |
| An `mcp_http` message | Never. The sidecar does not read the message, so it cannot tell a listing from a call that deletes: an `initialize` or a `tools/list` the app sends needs a proof too |

The connection kind in the request picks which of these three runs and nothing else, so relabelling a connection gains nothing: a secret sealed for an MCP server and sent as `http` is a `POST`, which is not a read. The path is not asked either: it is the caller's text, and `/v1/deploys.json` or an escaped spelling reaches the same handler upstream as `/v1/deploys`.

No route sends anything the caller wrote with a gated secret unless the gate passed. A call route (`/v1/exec`, a batch step) runs the gate. The token endpoint routes and a proxy's login have no proof to check, so they refuse a secret under signed gates outright, as a client secret or as a proxy login. A connector's OAuth binding item may carry signed gates: its own value is never sent, and its gates are the gates of every call made with the connector's token. Nothing of that token set is then posted without a proof:

- A token about to expire is refreshed only after the call's gate passed and its proof was spent. A call refused by the gate posts nothing to the token endpoint.
- `/v1/oauth/refresh` is refused (`X_HELPER_APPROVAL_REFUSED`, `missing`). The next approved call refreshes the set.
- `/v1/oauth/forget` destroys the set in the vault and skips the revocation at the provider (`revoked: false`). The tokens stay valid at the provider until they expire or the person revokes the grant there.

A proof covers one transmission of the approved message. When the upstream turns that transmission away for its session (a `404`, or a `400` to a message sent without a session) or its token (a `401`), the sidecar does not send the message again: it opens a new session or refreshes the token for the next call, and answers `X_HELPER_APPROVAL_REFUSED` with the reason `approval_spent`, so the app asks the person again. A call without a proof is sent again once, as before. The role probe of a `sql` connection (`/v1/probe/sql`) logs in with the secret and runs the sidecar's own statements in a read-only session, none of the caller's.

This is wider than the helper's reading of the same classes. The helper's built-in rules keep their preconditions (a `payments` tag or a `production` environment on the connection, or the tag on the secret, and for a deploy a path segment `deploy`, `deploys`, `deployment`, `deployments`, `release`, `releases`, `rollback` or `promote`), its `destroy_data` rule knows destructive SQL only, and it has no rule for a method-override header or an MCP message as such; the helper is told about the connection, the sidecar is not. So the two give the same decision wherever the helper gates, and the sidecar also gates every other call that is not a read. `managed_signed_gate_parity` in the red-team suite holds both halves, `managed_gate_other_door` the relabelled kinds and the other routes, and `managed_gate_safe_body` the body on a safe method.

A class that could never match on the helper's reading is still refused at seal and at regate with `X_SECRET_VALUE_INVALID` and a cause: `payment` needs the tag `payments` on the secret, `production_deploy` the tag `production`; `destroy_data` needs none. A switch that looks on and gates nothing is never sealed.

Changing the set needs a statement signed by a key already in it; the sidecar seals again under a new data key, and the change takes effect only through the pointer's swap, from which no replica opens the older envelope. A statement names the version it replaces, carries an expiry (at most a day ahead) and a nonce, and applies once: the sidecar spends the nonce in the key store every replica shares and keeps it until the expiry. So a change a person signed and the app then sat on cannot be posted again later for a fresh candidate; what a withheld activation has is the first post's candidate, for the 8 minutes a candidate has from its seal (counted from the seal itself, which an org key rotation does not move). Turning it on for an existing secret needs no signature, since the old set is empty, and takes effect the same way.

The limit of turning it on by regate: the statement of a first turn-on is signed by nothing, so the app that relays it chooses the approver keys in it. An app compromised at the moment gates are first turned on by regate can put in its own approver key, sign its own proofs from then on, and be the only one who can change the set. Turning it on by entering the value again from a native client (the phone, the companion, the helper) does not have that limit: the fingerprints are sealed with the value on the device, to an entry key checked against the offline root, and the app carries only ciphertext. A browser entry has the limit named under Entry. Once a set is sealed, the app cannot change it.

Limits of this build: a signed gate on the sidecar takes a request proof signed by a phone's P-256 key. A passkey assertion is refused (the envelope names no origin to check it against), and so is a task scope (its use counter needs a store this build does not have). The sidecar cannot read what an `mcp_http` message does, so a sealed class cannot be narrowed to the dangerous tools of an MCP connector: with any class sealed, every message through that secret needs a proof, listing tools included. A read is read from the method: an upstream that changes state on a plain `GET` is not gated. The method-override rule knows the three header names above and no other way a server may take its method (a `_method` field in a form or a query is not read). The session handshake of an MCP connector (`initialize` and `notifications/initialized`) is written by the sidecar itself, to the call's URL with the call's credential, after a message that passed its gate met a session error: it carries no proof of its own. A message that reaches a replica with no session at a stateful MCP server is refused there after one transmission, so it costs the person one approval. A token set under signed gates is not revoked at the provider when it is forgotten. The revocation endpoint of a set without signed gates is the one the app named at the exchange, held to the token endpoint's host and port: its path is the app's. Cached org keys and data keys are locked in memory only when the process's `mlockall` succeeds, which needs an unlimited memlock limit: plan 112 must give the sidecar's pod that limit, and until it does a cached key can reach swap.

### Sealed credential forms

A setup page is built from a form: a list of fields and the rules that say where each sealed field goes (plan 104 slice 27). The form is written by a preset or proposed by an agent, so it is data from someone who must not decide where a secret goes. Everything that matters is checked again in the sidecar, where the values are opened. The code is `crates/bma-vault/src/managed/{fields,forced,form_check,inject_rules,mask,carry}.rs`, `crates/bma-broker/src/inject_plan` and `placeholder.rs`, and `crates/bma-exec/src/form.rs`.

| A form can decide | A form cannot decide |
|---|---|
| Which fields exist, their labels and types | That a `password`, `token`, `multiline_secret`, `key_file` or `totp_seed` field, or one with a secret word in its name or label, stays out of the sealed set. The words are English and Spanish, with the word for a password in a few more languages. They are found in a joined name too (`smtppassword`, `SMTPpassword`, `stripeapikey`), side by side (`Database URL`), and through letters that look like others (`Pɑssword`): `vectors/credential-forms/forced-secret.json` is the rule. The sidecar refuses the entry (`X_SECRET_VALUE_INVALID`). A `switch`, a `select` and a `date` are exempt from the words: their value is picked, not typed |
| | What a label looks like. One with a character that shows nothing, a white space that is not a space or a no-break space, an enclosed letter, a small capital, or a word with letters of two scripts is refused: a person must read what the rule reads. A label in any script may hold a Latin word (`Ключ API`) |
| | That a header, a query parameter, a form field or a JSON member with the name of a credential (`authorization`, a cookie, a name like `x-api-key` or `access_token`) is written from a plain field or fixed text: a key would then be typed where it is not sealed. A query parameter, a form field and a JSON member may hold a value a person picked (`/private` from a switch) |
| Where a sealed field goes: a header, basic authentication, a query parameter, a path segment, a JSON or form body field, a database login, a SigV4 signature, a one-time code | Where the request goes. A rule has no scheme, host or port: it writes into a request the sealed binding already admitted, on every hop |
| | Anything after the values were typed. The hosts, the rule list (`inject_sha256`), the names of the sealed fields and the setup request are authenticated data of the envelope. A changed rule is another envelope, and that needs the values again |

These rules are asked when a form is made and when its entry is sealed, never of a form that was already answered: a word added to the list later binds the next form, and what people entered keeps working. `check_form` (`checkForm` in the page's build) is the first of the two. A field that is typed, with a secret word in its name or label, must be marked `secret` there or be renamed, and the refusal names the field and says so, before a person sees the form. (A `username` may stay unmarked and is sealed: an access key ID is one.)

Where a sealed form is used:

| Kind | Rules that apply |
|---|---|
| `http`, `mcp_http` | `header`, `basic`, `query`, `path`, `json_body`, `form_body`, `sigv4`, `totp`, written into every hop after the binding admitted it. A rule that writes the path or the body belongs to the request the scope judged, so such a call does not follow a redirect: the redirect is its result. A rule changes the bytes of its own value in a JSON body and no other. An `mcp_http` connection takes no rule that writes into the body, because the session's own messages have none of its fields (`X_SECRET_FORMAT_UNSUPPORTED`). On the Chrome extension only `header`, `basic` and `sigv4` (its declared injection kinds, `proto/capabilities.v1.json`); a form with another rule is refused there with `X_HELPER_UNSUPPORTED` |
| `sql` | `sql_login`. The user name and the database are plain fields, the password a sealed one, and the database must be the one the sealed binding names (`X_SECRET_BINDING_MISMATCH` otherwise) |
| `s3_presign` | `sigv4` for service `s3`, and no other rule beside it: a link would leave out what the other one writes. The link is signed for the rule's region, whatever the request or the row says. A link shows the id of its key to whoever holds it, and the form's author chose which field that is. So the id is a plain field, or a sealed `username` whose whole label asks for the ID of a key (`Access key ID`, `ID de clave de acceso`, and the others of `forced/key_id.rs`) and whose name holds no other secret word: a label that says more, or less, signs no link. The signature lets whoever holds the link try signing keys with nobody to count the attempts, so a signing key of fewer than 20 characters, the length of a password and not of a service's key, signs none. Any other form is refused (`X_SECRET_FORMAT_UNSUPPORTED`), and so is one with a session token, which a link would show (`X_BROKER_REQUEST_INVALID`), both before an approval is spent |
| A stdio server's variable, a proxy's login, an OAuth client secret, a vendor adapter's token, a release to the extension | None: these take one sealed value, and a form in their place is refused |

A `path` or `query` rule writes after the connection's scope judged the caller's URL: the scope sees the path the agent sent, and the rule then replaces the one segment or parameter the person sealed it for.

The sealed plaintext also lists every field of the form that holds a value, sealed or not. At call time the app hands in the plain values of the connection row (`connection.fields`), and the executor takes one only for a field that list names and that is not sealed. A value under a sealed field's name, or under a name the form never had, is refused with `X_SECRET_BINDING_MISMATCH`, before anything is sent. So the app cannot present a value of its own as a field a person sealed, and cannot shadow one. A form that lists a password in the open does not seal.

Refused field kinds (card numbers, bank logins, recovery codes, master passwords, passkeys) are refused by the page and by the app's form validation, which read the form's help and placeholder texts. The entry does not carry those texts, so the sidecar does not repeat that check.

#### Placeholders

An agent may write `{{name}}` in a call. For a plain field it is replaced wherever it stands, before the scope, the binding, the canonical request and the gate judge the call: what a person approves is the request with the plain values in it. For a sealed field, or a one-time code, it is accepted only at the exact position a rule fills, where the rule overwrites it. Anywhere else the call is refused with `X_SECRET_REFERENCE_INVALID`, `meta.field`, `meta.at` and one `meta.allowed` per position that is allowed. The call does not run and the agent's text is in no answer and no log line. A name that is neither is not ours: it is sent as the agent wrote it.

#### What an approval names

An approval covers every secret a call uses, by item and version, and every plain field it uses of a sealed form. The canonical request has a member `secrets`, a list with one entry per secret: its `use` (`connection`, `proxy` for the login of the connection's own proxy, `env:<NAME>` for a variable of a local server), its `item` and its `version`. A password manager's reference also has an `adapter`: the item and version of the token that reads the manager. An upstream sign-in is the connector's binding item with `token_set`, the name of the set: a refresh keeps it, another sign-in changes it. This holds for `http`, `sql`, `mcp_http`, a local server's tool, a signed link, a batch step and a test call. Another secret, or another version of the same one, makes another request.

Through a sealed form the connection's entry also has `fields`, an object of names and values with each plain field that any rule of the item reads (a tenant header, a query, path or body value, a basic user name, the user name and database of a database login, an access key id), and each one a placeholder was filled with. It is the text itself, not a digest, so an approver reads `"fields":{"tenant":"acme"}` in what they sign. If the app changes or adds such a value after the approval, the request is another request and is refused before anything is sent. One module writes the member (`bma_exec::secret_use`), for the sidecar, the helper and the browser core.

| In `fields` | Not in `fields` |
|---|---|
| Every plain field a rule reads, whatever the rule writes | A plain field nothing reads: it is not sent |
| Every plain field an agent's `{{name}}` was filled with, wherever it stood | A sealed field: not its value, its length or its name. Which fields are sealed and where they go is the item's own, and the app cannot change it |

A call that uses no secret has no `secrets` member. The rules of the member and its known answers are `vectors/canonical-secrets.json` (`vectors/README.md`). A plain value holds at most 4096 bytes, and only characters that show: no control or format character, no line or paragraph separator, no character that reorders text or has no width, and no white space but the space and the no-break space. So an approver sees all of it. A task approval covers a kind of call and not one request, so it covers these values no more than it covers a path or a body.

Responses are scanned for every sealed field of the item, in the forms listed above, for each line of 16 bytes or more of a multi-line field, for every value a rule rendered from a sealed field, for the `user:password` pair of basic authentication, and for the previous, current and next one-time code. The seed never reaches the agent, and neither does a code as such.

**What a scan gives away.** Redacting a value says that it was there. An agent that can make a host echo what it sends can post many guesses in one call and see which one comes back as `[redacted]`, or read it off the `redactions` count. A long value cannot be found that way. So a sealed value of a form has at least 8 bytes; a shorter one is refused when it is typed (`X_SECRET_VALUE_INVALID`), a four digit PIN included. What the caller wrote is not compared with a secret at all: the URL of a call that followed no redirect is answered as the caller gave it, before anything was written into it, and so is a header name in a refusal. After a redirect the URL is a server's text and is scanned. A one-time code has 6 to 8 digits by its nature: an agent that can use a form with a code can find the code that is valid now, for the 30 to 90 seconds it is. It cannot find the seed. A single value (not a form) is accepted from 4 bytes, with the warning `short_secret` under 8, and this limit holds for it too.

#### The display limit

For a person who manages the connection, a `token` field of 20 characters or more shows its last 4 characters, so one key can be told from another. At seal the sidecar puts those characters, and nothing else, in a second small envelope (`display_sealed`), under the same data key and bound to the org, the secret and the version. `POST /v1/vault/display` opens it only while the pointer names that version.

The sidecar cannot know who asks: the app says a signed-in person who manages the connection does. So, stated plainly: a compromised app can read the last 4 characters of a `token` field of an active secret, and nothing else of any sealed value. A token under 20 characters, a token that does not end in 4 printable ASCII characters, and every other field type show nothing. The display envelope has one fixed-size entry per `token` field, so its length says how many such fields the form has and nothing about their values. The mask an agent sees is the app's constant (`{"set": true, "masked": "••••••", "updated": "<date>"}`): it is built from the row's metadata and never from the vault.

What the app does see of a sealed value is its size: an entry and an envelope are as long as their plaintext. The app must not show or derive anything from that length.

#### One entry per link, and the test call

An entry made from a setup link carries the link's single-use id and the setup request's id in its HPKE `info`, and the request id again inside the ciphertext and in the envelope's authenticated data. Forwarded with another request, link, secret or org it does not open. The sidecar records each link id it sealed an entry for (`requests/<org>/<link>`, a create-only object kept as long as an entry could still be sealed) and refuses a second entry for it with `X_BROKER_REQUEST_REPLAYED`.

`POST /v1/vault/test` makes one `GET` of a path on a bound host through the normal executor and answers the status and a 200 character summary of the redacted body. It may open the candidate of the next version, so a person can test a value before the app activates it; the candidate must authenticate under its own candidate key. A form whose rules write into the request body has no such test (a `GET` carries none): the answer is `X_BROKER_REQUEST_INVALID` with the position. No other route opens a candidate. A test call is work like any other: its id runs once on a replica, and a cancel, a drain and an evict stop it. A hostile app can use the test route to make `GET` requests of any path on a bound host with a candidate it never activates. That is inside the stated limit of an app compromise (calls to already bound hosts), and narrower: `GET` only, no query, no headers, no body.

#### Raising a field to secret

`POST /v1/vault/seal` with `carry` takes an entry that holds only the raised fields. The sidecar opens the active envelope, adds the values and seals the next version. The entry must state the same hosts, ports, rules, tags, gates and extension keys as the active version, exactly, or the seal is refused with `X_SECRET_BINDING_MISMATCH`. It lists the raised fields and no other, each a plain field of the old form with the label and type it had there: a field cannot be added, removed, renamed or replaced this way. Activation retires the old key as always.

Under signed gates an approver of the secret agrees first. A raised field may be one a rule writes, and once it is sealed no approval shows its value, so a key of the active version's set signs a statement (`bma.managed-carry.v1`): the org, the secret, the version the carry makes, the names of the raised fields, the SHA-256 of the entry, and an expiry at most a day ahead. Without it, or for anything it does not name, the answer is `X_HELPER_GATE_SIGNATURE`. It lets one entry in, and an entry seals once. An approval given for the version before does not run the new one: the version is in the canonical request.

### Owner-blocked

| Piece | Waits on |
|---|---|
| The real key service: the project, the HSM key, the bucket, workload identity from our cluster, the alert on unwrap volume per org | Plan 112 slice 27. Until then the vault runs on the file-backed fake in development and tests only (`docs/key-service.md`) |
| A still-valid entry key certificate the record no longer names is refused by native clients (104/25 step 12, last case) | The entry key status service of plan 112 slice 27. Not built: its red-team case (`managed_entry_key_swap`) is `#[ignore]` and states the expectation. That file also models the helper, the companion and the phone as the library check they will compile; none of their binaries seals a managed entry yet (plans 105 and 108) |
| The key store bucket created with object versioning off and soft delete off, so a deleted key is gone (`docs/key-service.md`) | Plan 112 slice 27 |
| Isolation: own nodes and namespace for the broker role, a signed image verified at admission, two replicas, a dedicated database and nodes before real user data | Plan 112 |
| The security review and pen test before any real user key | Phase 8 |

## What waits on other work

| Piece | Waits on |
|---|---|
| Statement and match vectors run by hash | The application publishing `approval-statements.json` and `policy-match.json` |
| Adding phones, approver add and revoke statements, pause and resume | The device statements and QR pairing |
| Approving a list of requests at once | A published statement format. Until then a list proof is refused |
