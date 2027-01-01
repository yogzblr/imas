# Contract notes: stream C

Choices made where `BUILD.md` is silent, and every place this build differs from
or extends it. Each is the narrower choice.

## Bundles

- `inline`, `url`, `git` and `oci` are all implemented. `url` and `git` take
  `https://` only; `url` follows redirects only to `https://`, and a request
  carries no credentials. A wrong or missing `sha256` stops the job before
  anything is unpacked.
- A bundle may not hold a link of any kind. `file unarchive` may extract
  symbolic links whose target stays inside the destination (release archives
  have them); hard links, devices and links that leave are refused in both.
  "Stays inside" is judged on the disk, following links that are already there
  (`a -> .` with `b -> a/..` leaves), and every link in the destination is
  checked again after the last entry. A refused archive's links are removed;
  files already unpacked stay. A link that led out of the destination before
  the step is left alone.
- A later step of the same job that writes by a path into an unarchived
  destination (`file`, `download`, `template`, `config-patch`, `git`) fails if
  the path leads out of it through a link. `shell` is not restricted this way.
- `git`: the commit must be a full hash. The commit is fetched alone when the
  server allows it, otherwise the branches are fetched. The `.git` directory is
  removed and the tree must hold only files and directories.
- `oci`: anonymous access only; the manifest must be addressed by `sha256`, hold
  exactly one layer, and the layer must be `application/vnd.oci.image.layer.v1.tar+gzip`.
  There is no way to give registry credentials. Not run against a real registry
  (the test registry is a local fake).
- Limits: inline 5,000,000 bytes, url 128 MiB, layer 128 MiB, 100,000 entries
  and 1 GiB unpacked.

## Parameters and secrets

- A secret must be declared in the manifest as a `string` parameter and may not
  also be given in `params`. An undeclared parameter is refused.
- Values given by the payload: `int`, `bool`, `string` and `list`. A string for
  an `int` or `bool` parameter is converted; a `list` given as a string is split
  on commas.
- Every error, log line, report field and plan text is passed through the job's
  masker. Secrets reach the child only through the payload; no secret is written
  to disk by the engine. A secret that a step writes into a file (a `template`
  with the secret in it, a `shell` command) is the job's own act.

## Templates

The workflow file is **read as YAML first**, and templates are then rendered
into the strings it holds, one string at a time. Rendered text is never read as
YAML, or as a template, again. So no value, however a template reaches it
(`params.p`, `params.get(...)`, `params.items()`, a built-up key,
`| b64decode`), can add a job, a step or a field. This differs from BUILD.md,
which has the whole file rendered before it is parsed.

- **The file must be YAML as written.** A value that starts with a template is
  quoted (`path: "{{ params.dir }}"`). A block tag (`{% if %}`, `{% for %}`)
  works inside one string; it cannot surround lines of the file, so jobs and
  steps are made conditional with `when` and repeated with `for_each` (below).
  A `list` parameter cannot be spliced into a list field (`{{ }}` produces
  text).
- A step's `with` is rendered just before the step runs, with `params`,
  `steps`, `manifest_dir` and `env`. A key of a map below a field may be a
  template; a field's name may not, and two keys that render to the same text
  fail the step.
- `name` (workflow, job, step), `retries`, `ignore_errors`, `retry_delay` and
  `timeout` may be templates of `params`, `manifest_dir` and `env`. They are
  rendered once before anything runs. **Secrets, `steps` and `item` are not
  available there**, since names are logged and reported.
- `uses`, `needs` and `output` may not be templates: they say what runs and in
  which order.
- A template in a `with` that does not parse, or a block tag that uses `steps`,
  is found before any step runs.
- To write the literal text `{{ x }}` into a `with`, use
  `{% raw %}{{ x }}{% endraw %}`, or set `template_delimiters: alternative` in
  the manifest, which makes `{< >}`, `{<% %>}` and `{<# #>}` the delimiters and
  leaves `{{ }}` as text.
- Undefined values are errors. `include`, `extends`, `import` and `from` do not
  exist, so a template can read no file; `file_content` reads inside the bundle
  only.
- `{{ }}` always produces text. Actions in this package convert a string to a
  number or boolean field and a number to a string field; `config-patch` takes
  typed values from `json_value` (below).
- `steps.<key>` is the step's stdout, parsed when it is a JSON object or array
  (`steps.<key>.<field>`); other output stays text. It is never rendered.
- gonja: a conditional expression nested in another must be in parentheses.
  `'a' if x else 'b' if y else 'c'` is a parse error (never a wrong answer);
  write `'a' if x else ('b' if y else 'c')`. Tested in `tmpl/tmpl_test.go`.
- `indent(n)` indents every non-empty line (the Helm behaviour, not Jinja's
  skip-the-first-line); `nindent(n)` starts with a newline. `trim` removes all
  surrounding white space.

## when and for_each

**Extension** of `BUILD.md`. Neither can add a job, a step or a field.

`when`, on a job or a step, is `true`, `false`, or a template that renders to
one of them (any case). A bare expression (`when: params.on`) is refused. What
it renders is only compared with the two words; it is never read again. It sees
`params` (secrets too), `steps`, `manifest_dir`, `env` and, on a `for_each`
step, `item`. A job's is read when the job would start; a step's just before the
step, once per item. A `when` that cannot be rendered or gives anything else
fails the job, **even with `ignore_errors`**, and its error does not quote what
was rendered.

`for_each`, on a step, names a list, written without delimiters:
`params.<name>` (declared as `list`) or `steps.<output>[.<field>...]` (a number
indexes a list). The output must be set by an earlier step of the same job or
by a job of an earlier layer. The step runs once per item, in order, one at a
time, with the item as `item` in its `with`, its `when` and the files its
`template` action renders. `retries` and `timeout` apply to each item. A
failure stops the remaining items unless `ignore_errors` is set. `item` is a
value like a parameter: nothing in it is read as YAML or as a template, so
quote it in a command as you would a parameter. `uses`, `output` and the step's
other fields are the same for every item, and every run is held to the
allowlist. A list that is missing, is not a list or has more than 1000 items
(or takes the run past 10,000 steps) fails the job, even with `ignore_errors`.

The output of a `for_each` step is a list with one entry per item that ran, in
order, so it is shorter than the input when `when` skips items, and it is `[]`
when the input is empty or every item is skipped.

**A skipped step's output is not set.** It is not `""` or null, so that a
command is not run with a hole in it. A `with` or `when` that uses it fails like
any undefined value; write `steps.<key> is defined`, `'<key>' in steps` or
`| default(...)` where it may be absent. A `for_each` over it is skipped too,
and its own output is not set either. (A list or map written inside a template,
`[steps.x]`, does not fail on an unset value: gonja puts in an empty or
`Undefined` entry.)

**A skipped job's dependents are skipped**, and theirs, and their `when` is not
read. A job is skipped when its `when` is false or a job it needs was skipped.
A job whose `when` holds but whose steps were all skipped is **not** skipped:
its dependents run. So to make work optional without stopping what comes after
it, put `when` on the steps, not on the job. Skipping is not a failure.

## Actions

- `shell`: `sh -c` on Unix; `powershell.exe -NoProfile -NonInteractive -Command`
  on Windows. The environment is the minimal one the engine builds plus the
  step's `env`. The process leads its own group (Unix) or is ended with
  `taskkill /T` (Windows) when the step ends; the job's Job Object (stream A) is
  the backstop. A failing step's error holds the exit status and the last line
  of stderr (at most 300 bytes), masked.
- `http`, `run_sql`: the step's `with` is the agent action's arguments and the
  step output is that action's result as JSON. They call stream B's `Run`; they
  fail with "not built" until B merges. Header values and the DSN are added to
  the masker.
- `download`: `https` only, no credentials in the URL, redirects only to
  `https`, and `headers` are dropped on a redirect to another host. The file is
  written beside the destination and renamed after the checksum matches.
  `checksum` is optional, as in `BUILD.md`; the step output records the SHA-256
  it computed. Limit 4 GiB.
- `file`: relative paths start in the bundle (`dest` too). A relative `src` is
  read through the bundle's root, so `..` and links cannot leave it. `mode` is
  octal text (`"0755"`) or the number YAML gives for `0755`; a number above 0777
  is refused as a likely decimal mistake, and setuid, setgid and sticky are not
  supported. `remove` refuses a filesystem root and the bundle directory.
  `chmod` is an error on Windows. `archive` writes zip and tar.gz.
- `git`: `https` only, `go-git`, no `git` binary and no host git configuration.
  `ref` may be a branch, a tag, a `refs/` name or a full commit hash; `depth`
  defaults to 1. `dest` must be empty or new. The step output is
  `{"commit","dest"}`.
- `template`: **extension** of `BUILD.md`: files render with the same context as
  a `with` (`params`, `steps`, `manifest_dir`, `env`) plus `vars`, using the
  manifest's delimiters. A new file gets mode 0600 because it may hold a secret;
  an existing file keeps its mode.
- `config-patch`: YAML keeps comments, order, quoting of text and the file's
  indent; JSON keeps the layout of what it does not touch (a new key is
  appended in compact form); TOML loses comments. A path is `a.b[0].c` with `\.`
  for a dot. `index == length` appends; further is an error. Deleting a missing
  path is not an error. **Extension:** an operation takes exactly one of `value`
  (text stays text), `json_value` (a JSON document, typed), or `delete: true`.
  The file must exist. An operation list that changes nothing leaves the file
  untouched, and a failing list changes nothing.

## Result

`output` is `{"workflow","mode","layers","steps","outputs"}`. Besides
`succeeded`, `failed` and `ignored`, a step's status can be `skipped`,
`cancelled` and, in plan mode, `planned`. A `skipped` row has a `reason` when
`when` or `for_each` skipped it (its own, its job's, or a needed job's) and none
when a failure or cancel came first. A `for_each` step has one row per item,
with `index` (from 0), and logs and errors call it `name[index]`; until its list
is read, or if it has no items, it has one row without `index`. A step row has
`retries` and, in plan mode, `plan`, `reason` and `item`. `outputs` holds each output key's
stdout (for a `for_each` step, a list of them); the oldest is dropped first when the whole is over 1 MiB and
`truncated` is set. The job's exit code is 1 and `error` names the first
failing job and step when any step failed.

## Plan mode

Nothing runs. The actions here do not implement `registry.Planner`, so a plan
of a bundle that uses only them lists layers, jobs, steps and retries and
nothing more. A step whose `with` needs an output of an earlier step is listed
with a note. Stream E's `helm` and `kube-apply` show diffs through `Planner`.
The mode, bundle, allowlist and `with` checks run exactly as in run mode.

A `when` that does not use `steps` is decided as in a run, and a false one shows
`skipped` with its `reason`; a skipped step with an output says the output is
not set, and dependents of a skipped job show `needs job "X", which was
skipped`. A `for_each` over a parameter is listed once per item, with the item
(masked, cut at 200 bytes) in `item`. What depends on an output is `planned`
with a `reason` that says so: a `when` that uses `steps`, what follows from it,
and a `for_each` over an output, which is one row. A template that reads
`steps` is never rendered in a plan, not even to test whether an output is
defined.

## Allowlist

Every step's `uses` must be in the agent's `allowed_actions` (stream 0's
rule); that is checked for all steps before the first runs.
