// Command vlt reads, writes and searches secrets in a Vaultwarden account.
// It is built for non-interactive use: nothing sensitive is accepted on the
// command line, and nothing sensitive is printed unless explicitly asked for.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/noir017/vlt/internal/crypt"
	"github.com/noir017/vlt/internal/secret"
	"github.com/noir017/vlt/internal/store"
	"github.com/noir017/vlt/internal/totp"
	"github.com/noir017/vlt/internal/vw"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitNotFound = 3
	exitAuth     = 4
	exitNetwork  = 5
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "get":
		return cmdGet(rest)
	case "set":
		return cmdSet(rest)
	case "ls", "list":
		return listImpl(rest, false)
	case "find":
		return listImpl(rest, true)
	case "rm", "remove":
		return cmdRemove(rest)
	case "mv", "rename":
		return cmdMove(rest)
	case "restore", "undelete":
		return cmdRestore(rest)
	case "trash":
		return cmdTrash(rest)
	case "run":
		return cmdRun(rest)
	case "doctor":
		return cmdDoctor(rest)
	case "lock":
		return cmdLock(rest)
	case "version", "-v", "--version":
		fmt.Printf("vlt %s (%s, %s)\n", version, commit, date)
		return exitOK
	case "help", "-h", "--help":
		usage(os.Stdout)
		return exitOK
	default:
		fmt.Fprintf(os.Stderr, "vlt: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `vlt - secrets for agents, via Vaultwarden

  vlt get <name>|--id <id> [--field <field>] [--stdout] [--reveal] [--json]
  vlt set <name> [--username U] [--uri U]...
                 [--field name=value]... [--field-hidden name=value]...
                 [--password-stdin | --password-file F | --generate [--length N]]
                 [--note-stdin | --note-file F] [--type login|note] [--folder F]
  vlt ls [query] [--folder F] [--folders|-F] [--json]
  vlt find <query> [--json]
  vlt mv <name> [<new>] [--folder F] [--id <id>] [--json]
  vlt rm <name>... [--folder F] [--yes]     (always moves to the trash)
  vlt restore <name>... | --id <id>
  vlt trash [--json]
  vlt run --env KEY=<name>.<field> [--env ...] -- <command> [args...]
  vlt doctor
  vlt lock

get, ls, find, trash and run may use a local copy the server confirmed less
than 60 seconds ago; --fresh makes them ask again.

Secrets are read from stdin, a file, or --generate, never from the command
line. Secret fields are masked unless --reveal is given, and are refused when
stdout is a terminal.
`)
}

// ---------------------------------------------------------------- plumbing

type app struct {
	cfg        *secret.Config
	cl         *vw.Client
	vault      *store.Vault
	red        *secret.Redactor
	cache      string
	freshLogin bool
	vaultHit   bool // vault came from disk
	unchecked  bool // and this run did not ask the server whether it is current
}

// vaultMaxAge is how long a copy confirmed by the server is used without
// asking again. It bounds how late a change made elsewhere is noticed.
const vaultMaxAge = 60 * time.Second

// openApp loads the vault. fresh always asks the server whether the local copy
// is current. Commands that write must set it: they send back whole items, so
// starting from an old one would undo changes made elsewhere.
func openApp(ctx context.Context, path string, fresh bool) (*app, error) {
	cfg, err := secret.Load(path)
	if err != nil {
		return nil, err
	}
	a := &app{
		cfg:   cfg,
		cl:    vw.New(cfg.Server, cfg.Email, version),
		red:   &secret.Redactor{},
		cache: secret.CachePath(),
	}
	a.red.Add(cfg.Password)
	a.cl.AfterWrite = func() {
		if err := secret.MarkVaultWritten(secret.VaultPath(a.cache)); err != nil {
			fmt.Fprintf(os.Stderr, "vlt: warning: cannot expire the cached vault, reads may be up to %s old: %v\n", vaultMaxAge, err)
		}
	}

	sync, err := a.resume(ctx, fresh)
	if err == nil && sync == nil {
		sync, err = a.login(ctx)
	}
	if err != nil {
		return nil, err
	}
	if a.vault, err = store.New(sync, a.cl.Key); err != nil {
		return nil, err
	}
	return a, nil
}

// resume opens the vault with the cached session. It returns nil without an
// error when there is none, or the server no longer accepts it.
func (a *app) resume(ctx context.Context, fresh bool) (*vw.Sync, error) {
	cfg, cl := a.cfg, a.cl
	c, ok := secret.LoadCache(a.cache, cfg.Server, cfg.Email)
	if !ok {
		return nil, nil
	}
	cl.Token = c.Token
	if c.KDF != nil {
		cl.KDF = crypt.KDFParams{
			Type:        c.KDF.Type,
			Iterations:  c.KDF.Iterations,
			Memory:      c.KDF.Memory,
			Parallelism: c.KDF.Parallelism,
		}
		cl.WarmMaster(cfg.Password)
		if !fresh {
			if s := recentVault(cl, cfg, a.cache); s != nil {
				a.vaultHit, a.unchecked = true, true
				return s, nil
			}
		}
	}

	s, hit, err := loadVault(ctx, cl, cfg, a.cache)
	if isAuthError(err) {
		_ = secret.ClearCache(a.cache)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if c.KDF == nil {
		// Cache written by an older vlt: prelogin once to learn the KDF
		// parameters needed to unlock the account key.
		if err := cl.Prelogin(ctx); err != nil {
			return nil, err
		}
	}
	err = cl.UnlockWithPassword(s.Profile.Key, cfg.Password)
	if err != nil && c.KDF != nil {
		// The server may have changed the KDF; refetch and retry.
		if perr := cl.Prelogin(ctx); perr == nil {
			err = cl.UnlockWithPassword(s.Profile.Key, cfg.Password)
		}
	}
	if err != nil {
		return nil, err
	}
	if c.KDF == nil {
		// Upgrade the entry so the next run skips prelogin too.
		a.saveSession(time.Until(c.ExpiresAt))
	}
	a.vaultHit = hit
	return s, nil
}

// login opens the vault with the master password.
func (a *app) login(ctx context.Context) (*vw.Sync, error) {
	a.freshLogin = true
	if err := a.cl.Prelogin(ctx); err != nil {
		return nil, err
	}
	ttl, err := a.cl.Login(ctx, a.cfg.Password)
	if err != nil {
		return nil, err
	}
	a.saveSession(ttl)
	s, hit, err := loadVault(ctx, a.cl, a.cfg, a.cache)
	a.vaultHit = hit
	return s, err
}

func (a *app) saveSession(ttl time.Duration) {
	if err := secret.SaveCache(a.cache, a.cfg.Server, a.cfg.Email, a.cl.Token, ttl, cacheKDF(a.cl.KDF)); err != nil {
		fmt.Fprintf(os.Stderr, "vlt: warning: cannot cache session: %v\n", err)
	}
}

// recentVault returns the local copy, unlocked, if the server confirmed it a
// moment ago. It returns nil when the server has to be asked.
func recentVault(cl *vw.Client, cfg *secret.Config, cache string) *vw.Sync {
	raw, ok := secret.LoadRecentVault(secret.VaultPath(cache), cfg.Server, cfg.Email, vaultMaxAge)
	if !ok {
		return nil
	}
	s, err := cl.DecodeSync(raw)
	if err != nil || cl.UnlockWithPassword(s.Profile.Key, cfg.Password) != nil {
		return nil
	}
	return s
}

// find looks an item up. A miss in an unchecked copy is looked up again after
// asking the server: the item may have just been created elsewhere.
func (a *app) find(ctx context.Context, lookup func(*store.Vault) (*store.Item, error)) (*store.Item, error) {
	it, err := lookup(a.vault)
	if a.unchecked && errors.Is(err, store.ErrNotFound) {
		b, err := openApp(ctx, a.cfg.Path, true)
		if err != nil {
			return nil, err
		}
		b.red = a.red
		*a = *b
		return lookup(a.vault)
	}
	return it, err
}

// loadVault returns the current vault and whether it came from disk. The stored
// copy is used only when the server reports the same revision; if that check
// fails the call fails, because an unchecked copy could hold a rotated password.
func loadVault(ctx context.Context, cl *vw.Client, cfg *secret.Config, cache string) (*vw.Sync, bool, error) {
	checked := time.Now()
	rev, err := cl.Revision(ctx)
	if err != nil {
		return nil, false, err
	}
	path := secret.VaultPath(cache)
	if raw, ok := secret.LoadVault(path, cfg.Server, cfg.Email, rev.Stamp); ok {
		if s, err := cl.DecodeSync(raw); err == nil {
			// Failing to record this only costs the next run a round trip.
			_ = secret.ConfirmVault(path, checked)
			return s, true, nil
		}
	}
	raw, err := cl.SyncRaw(ctx)
	if err != nil {
		return nil, false, err
	}
	s, err := cl.DecodeSync(raw)
	if err != nil {
		return nil, false, err
	}
	if rev.Settled {
		if err := secret.SaveVault(path, cfg.Server, cfg.Email, rev.Stamp, raw, checked); err != nil {
			fmt.Fprintf(os.Stderr, "vlt: warning: cannot cache vault: %v\n", err)
		}
	}
	return s, false, nil
}

func cacheKDF(k crypt.KDFParams) *secret.KDF {
	return &secret.KDF{Type: k.Type, Iterations: k.Iterations, Memory: k.Memory, Parallelism: k.Parallelism}
}

func (a *app) fail(err error) int {
	fmt.Fprintf(os.Stderr, "vlt: %s\n", a.red.Clean(err.Error()))
	return classify(err)
}

func classify(err error) int {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return exitNotFound
	case isAuthError(err):
		return exitAuth
	case isNetError(err):
		return exitNetwork
	default:
		return exitError
	}
}

func isAuthError(err error) bool {
	var he *vw.HTTPError
	if errors.As(err, &he) {
		return he.Status == 401 || he.Status == 403
	}
	return false
}

func isNetError(err error) bool {
	var ne *vw.NetError
	return errors.As(err, &ne)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseArgs accepts flags and positionals in any order, and keeps everything
// after "--" as positionals (needed by run).
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	head, tail := args, []string(nil)
	for i, a := range args {
		if a == "--" {
			head, tail = args[:i], args[i+1:]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(head); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		head = rest[1:]
	}
	return append(pos, tail...), nil
}

// ---------------------------------------------------------------- get

func cmdGet(args []string) int {
	fs := newFlags("get")
	cfgPath := configFlag(fs)
	fresh := freshFlag(fs)
	id := fs.String("id", "", "look the item up by id instead of name")
	trash := fs.Bool("trash", false, "look in the trash")
	field := fs.String("field", "", "field to print: name, username, password, totp, uri, notes")
	toStdout := fs.Bool("stdout", false, "print the value (defaults to password)")
	reveal := fs.Bool("reveal", false, "allow secret output to a terminal")
	asJSON := fs.Bool("json", false, "JSON output")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(err)
	}
	if *id == "" && (len(pos) != 1 || strings.TrimSpace(pos[0]) == "") {
		return usageError(errors.New("get needs exactly one item name, or --id"))
	}
	if *id != "" && len(pos) != 0 {
		return usageError(errors.New("use either a name or --id, not both"))
	}
	name := ""
	if len(pos) == 1 {
		name = pos[0]
	}

	a, err := openApp(context.Background(), *cfgPath, *fresh)
	if err != nil {
		return failPlain(err)
	}
	item, err := a.find(context.Background(), func(v *store.Vault) (*store.Item, error) {
		switch {
		case *id != "" && *trash:
			return v.FindTrashedByID(*id)
		case *id != "":
			return v.FindByID(*id)
		case *trash:
			return v.FindTrashed(name)
		default:
			return v.Find(name)
		}
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) && !*trash {
			if _, terr := a.vault.FindTrashed(name); terr == nil {
				return a.fail(fmt.Errorf("%q is in the trash; use vlt restore %s, or vlt get --trash %s", name, name, name))
			}
		}
		return a.fail(err)
	}

	f := *field
	if f == "" && *toStdout {
		f = "password"
	}
	if f != "" {
		val, err := itemField(item, f)
		if err != nil {
			return a.fail(err)
		}
		if isSecretField(f, item) {
			a.red.Add(val)
			if isTTY(os.Stdout) && !*reveal && !*toStdout {
				return usageError(fmt.Errorf("refusing to print %s to a terminal; use --stdout or --reveal", f))
			}
		}
		fmt.Println(val)
		return exitOK
	}

	if *asJSON {
		out := map[string]any{
			"id":       item.ID,
			"name":     item.Name,
			"username": item.Username,
			"uris":     item.URIs,
			"folder":   item.Folder,
			"updated":  item.Updated,
			"type":     item.Type,
		}
		if len(item.Fields) > 0 {
			fieldsOut := make([]map[string]any, len(item.Fields))
			for i, cf := range item.Fields {
				fo := map[string]any{
					"name": cf.Name,
					"type": cf.Type,
				}
				if cf.Type != 1 || *reveal {
					fo["value"] = cf.Value
				}
				fieldsOut[i] = fo
			}
			out["fields"] = fieldsOut
		}
		if *reveal {
			out["password"] = item.Password
			out["totp"] = item.TOTP
			out["notes"] = item.Notes
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return exitOK
	}

	fmt.Printf("name:     %s\n", item.Name)
	fmt.Printf("username: %s\n", item.Username)
	if len(item.URIs) > 0 {
		fmt.Printf("uri:      %s\n", strings.Join(item.URIs, ", "))
	}
	if item.Folder != "" {
		fmt.Printf("folder:   %s\n", item.Folder)
	}
	for _, cf := range item.Fields {
		if cf.Type == 1 {
			fmt.Printf("field %s: <hidden, use --field %s --stdout>\n", cf.Name, cf.Name)
		} else {
			fmt.Printf("field %s: %s\n", cf.Name, cf.Value)
		}
	}
	if !item.Updated.IsZero() {
		fmt.Printf("updated:  %s\n", item.Updated.Local().Format("2006-01-02 15:04:05"))
	}
	if item.HasSecret() {
		fmt.Printf("password: <hidden, use --field password --stdout>\n")
	}
	return exitOK
}

// ---------------------------------------------------------------- set

type optString struct {
	set bool
	val string
}

func (o *optString) String() string     { return o.val }
func (o *optString) Set(v string) error { o.set, o.val = true, v; return nil }

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func cmdSet(args []string) int {
	fs := newFlags("set")
	cfgPath := configFlag(fs)
	var username, folder, typ optString
	var uris, customFields, customHiddenFields stringList
	var passwordStdin, generate, noteStdin, totpStdin bool
	var passwordFile, noteFile, totpFile string
	var length int
	fs.Var(&username, "username", "username")
	fs.Var(&uris, "uri", "URI (repeatable)")
	fs.Var(&customFields, "field", "custom field name=value (repeatable, empty value deletes)")
	fs.Var(&customHiddenFields, "field-hidden", "custom hidden field name=value (repeatable)")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "read the password from stdin")
	fs.StringVar(&passwordFile, "password-file", "", "read the password from a file")
	fs.BoolVar(&generate, "generate", false, "generate a random password")
	fs.IntVar(&length, "length", 32, "generated password length")
	fs.BoolVar(&noteStdin, "note-stdin", false, "read notes from stdin")
	fs.StringVar(&noteFile, "note-file", "", "read notes from a file")
	fs.BoolVar(&totpStdin, "totp-stdin", false, "read a TOTP secret from stdin")
	fs.StringVar(&totpFile, "totp-file", "", "read a TOTP secret from a file")
	fs.Var(&typ, "type", "login or note")
	fs.Var(&folder, "folder", "folder (default: agent)")
	asJSON := fs.Bool("json", false, "print the resulting item as JSON")
	pos, perr := parseArgs(fs, args)
	if perr != nil {
		return usageError(perr)
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return usageError(errors.New("set needs exactly one item name"))
	}
	name := pos[0]
	parsedFields, err := parseCustomFieldArgs(customFields, customHiddenFields)
	if err != nil {
		return usageError(err)
	}
	if typ.set && typ.val != "login" && typ.val != "note" {
		return usageError(errors.New("--type must be login or note"))
	}
	sources := 0
	for _, on := range []bool{passwordStdin, passwordFile != "", generate} {
		if on {
			sources++
		}
	}
	if sources > 1 {
		return usageError(errors.New("use only one of --password-stdin, --password-file, --generate"))
	}
	if noteStdin && noteFile != "" {
		return usageError(errors.New("use only one of --note-stdin and --note-file"))
	}
	if totpStdin && totpFile != "" {
		return usageError(errors.New("use only one of --totp-stdin and --totp-file"))
	}
	if totpStdin && isTTY(os.Stdin) {
		return usageError(errors.New("--totp-stdin needs a pipe; stdin is a terminal"))
	}
	stdinUses := 0
	for _, on := range []bool{passwordStdin, noteStdin, totpStdin} {
		if on {
			stdinUses++
		}
	}
	if stdinUses > 1 {
		return usageError(errors.New("only one of --password-stdin, --note-stdin and --totp-stdin can read stdin"))
	}
	if passwordStdin && isTTY(os.Stdin) {
		return usageError(errors.New("--password-stdin needs a pipe; stdin is a terminal"))
	}
	if noteStdin && isTTY(os.Stdin) {
		return usageError(errors.New("--note-stdin needs a pipe; stdin is a terminal"))
	}

	a, err := openApp(context.Background(), *cfgPath, true)
	if err != nil {
		return failPlain(err)
	}
	for _, cf := range parsedFields {
		if cf.Type == 1 && cf.Value != "" {
			a.red.Add(cf.Value)
		}
	}

	var password string
	switch {
	case passwordStdin:
		password, err = readInput(os.Stdin)
	case passwordFile != "":
		password, err = readFile(passwordFile)
	case generate:
		password, err = generatePassword(length)
	}
	if err != nil {
		return usageError(err)
	}
	if password != "" {
		a.red.Add(password)
	}

	var totpSecret string
	if totpStdin || totpFile != "" {
		if totpStdin {
			totpSecret, err = readInput(os.Stdin)
		} else {
			totpSecret, err = readFile(totpFile)
		}
		if err != nil {
			return usageError(err)
		}
		if totpSecret != "" {
			if _, err := totp.Parse(totpSecret); err != nil {
				return usageError(fmt.Errorf("--totp: %w", err))
			}
			a.red.Add(totpSecret)
		}
	}

	var notes string
	switch {
	case noteStdin:
		notes, err = readInput(os.Stdin)
	case noteFile != "":
		notes, err = readFile(noteFile)
	}
	if err != nil {
		return usageError(err)
	}

	passwordSet := passwordStdin || passwordFile != "" || generate
	notesSet := noteStdin || noteFile != ""

	existing, findErr := a.vault.Find(name)
	if findErr != nil && !errors.Is(findErr, store.ErrNotFound) {
		return a.fail(findErr)
	}
	if errors.Is(findErr, store.ErrNotFound) {
		if _, terr := a.vault.FindTrashed(name); terr == nil {
			fmt.Fprintf(os.Stderr, "vlt: warning: %q is in the trash; the new item is created alongside it (vlt restore %s)\n", name, name)
		}
	}
	kind := "login"
	if typ.set {
		kind = typ.val
	} else if existing != nil && existing.Type == 2 {
		kind = "note"
	}
	if existing == nil && kind == "login" && !passwordSet {
		return usageError(errors.New("new login item needs --password-stdin, --password-file or --generate"))
	}

	folderID := ""
	if folder.set {
		if folder.val != "" {
			folderID, err = ensureFolder(context.Background(), a, folder.val)
			if err != nil {
				return a.fail(err)
			}
		}
	} else if existing != nil {
		folderID = existing.FolderID
	} else {
		inferred := inferFolder(name)
		if inferred != "" {
			folderID, err = ensureFolder(context.Background(), a, inferred)
			if err != nil {
				return a.fail(err)
			}
		}
	}

	if existing == nil {
		body, err := buildNewItem(a, name, kind, username, uris, password, notes, totpSecret, folderID, parsedFields)
		if err != nil {
			return a.fail(err)
		}
		created, err := a.cl.CreateCipher(context.Background(), body)
		if err != nil {
			return a.fail(err)
		}
		if *asJSON {
			printItemJSON(created.ID, name, "created")
		} else {
			fmt.Printf("created %s\n", name)
		}
		return exitOK
	}

	body, err := buildUpdate(a, existing, name, kind, username, uris, password, notes, totpSecret,
		totpStdin || totpFile != "", passwordSet, notesSet, folderID, folder.set, parsedFields)
	if err != nil {
		return a.fail(err)
	}
	if _, err := a.cl.UpdateCipher(context.Background(), existing.ID, body); err != nil {
		return a.fail(err)
	}
	if *asJSON {
		printItemJSON(existing.ID, name, "updated")
	} else {
		fmt.Printf("updated %s\n", name)
	}
	return exitOK
}

func buildNewItem(a *app, name, kind string, username optString, uris []string, password, notes, totpSecret, folderID string, fields []customFieldArg) (map[string]any, error) {
	itemKey, err := crypt.NewItemKey()
	if err != nil {
		return nil, err
	}
	wrapped, err := a.cl.Key.WrapItemKey(itemKey)
	if err != nil {
		return nil, err
	}
	encName, err := itemKey.Encrypt([]byte(name))
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"type":           itemType(kind),
		"name":           encName,
		"key":            wrapped,
		"favorite":       false,
		"reprompt":       0,
		"organizationId": nil,
		"encryptedFor":   a.vault.UID,
	}
	if folderID != "" {
		body["folderId"] = folderID
	}
	if notes != "" {
		enc, err := itemKey.Encrypt([]byte(notes))
		if err != nil {
			return nil, err
		}
		body["notes"] = enc
	}
	if err := applyCustomFields(itemKey, body, fields); err != nil {
		return nil, err
	}
	if kind == "note" {
		body["secureNote"] = map[string]any{"type": 0}
		return body, nil
	}
	login := map[string]any{
		"uris":     nil,
		"username": nil,
		"password": nil,
		"totp":     nil,
	}
	encURIs, err := uriList(itemKey, uris)
	if err != nil {
		return nil, err
	}
	login["uris"] = encURIs
	if username.set && username.val != "" {
		enc, err := itemKey.Encrypt([]byte(username.val))
		if err != nil {
			return nil, err
		}
		login["username"] = enc
	}
	if password != "" {
		enc, err := itemKey.Encrypt([]byte(password))
		if err != nil {
			return nil, err
		}
		login["password"] = enc
	}
	if totpSecret != "" {
		enc, err := itemKey.Encrypt([]byte(totpSecret))
		if err != nil {
			return nil, err
		}
		login["totp"] = enc
	}
	body["login"] = login
	return body, nil
}

func buildUpdate(a *app, item *store.Item, name, kind string, username optString, uris []string, password, notes, totpSecret string, totpSet, passwordSet, notesSet bool, folderID string, folderSet bool, fields []customFieldArg) (map[string]any, error) {
	raw, err := store.CloneRaw(item.Raw)
	if err != nil {
		return nil, err
	}
	itemKey, err := itemKeyForUpdate(a.cl.Key, raw)
	if err != nil {
		return nil, err
	}
	encName, err := itemKey.Encrypt([]byte(name))
	if err != nil {
		return nil, err
	}
	raw["name"] = encName
	raw["type"] = itemType(kind)
	raw["encryptedFor"] = a.vault.UID
	if folderSet {
		if folderID != "" {
			raw["folderId"] = folderID
		} else {
			raw["folderId"] = nil
		}
	}
	if notesSet {
		if notes == "" {
			raw["notes"] = nil
		} else {
			enc, err := itemKey.Encrypt([]byte(notes))
			if err != nil {
				return nil, err
			}
			raw["notes"] = enc
		}
	}
	if kind == "note" {
		delete(raw, "login")
		return raw, nil
	}
	login, ok := raw["login"].(map[string]any)
	if !ok {
		login = map[string]any{}
		raw["login"] = login
	}
	if username.set {
		if username.val == "" {
			login["username"] = nil
		} else {
			enc, err := itemKey.Encrypt([]byte(username.val))
			if err != nil {
				return nil, err
			}
			login["username"] = enc
		}
	}
	// Entries written by vlt <= 0.5.0 hold plaintext URIs, which official
	// clients cannot decrypt; any update re-encrypts them.
	if len(uris) == 0 && store.HasPlainURI(login) {
		uris = item.URIs
	}
	if len(uris) > 0 {
		encURIs, err := uriList(itemKey, uris)
		if err != nil {
			return nil, err
		}
		login["uris"] = encURIs
		// legacy single-URI field mirrors uris[0]; drop the stale copy
		delete(login, "uri")
	}
	if passwordSet {
		if password == "" {
			login["password"] = nil
		} else {
			enc, err := itemKey.Encrypt([]byte(password))
			if err != nil {
				return nil, err
			}
			login["password"] = enc
		}
	}
	if totpSet {
		if totpSecret == "" {
			login["totp"] = nil
		} else {
			enc, err := itemKey.Encrypt([]byte(totpSecret))
			if err != nil {
				return nil, err
			}
			login["totp"] = enc
		}
	}
	if err := applyCustomFields(itemKey, raw, fields); err != nil {
		return nil, err
	}
	return raw, nil
}

// itemKeyForUpdate returns the key that must encrypt a cipher's fields.
// Items that already carry a wrapped item key keep it; keyless items written
// by older clients are migrated in place: every EncString is re-encrypted
// under a fresh item key before the item is written back.
func itemKeyForUpdate(accountKey *crypt.Key, raw map[string]any) (*crypt.Key, error) {
	if wrapped, _ := raw["key"].(string); wrapped != "" {
		return accountKey.UnwrapItemKey(wrapped)
	}
	itemKey, err := crypt.NewItemKey()
	if err != nil {
		return nil, err
	}
	if err := rewrapTree(raw, accountKey, itemKey); err != nil {
		return nil, err
	}
	wrapped, err := accountKey.WrapItemKey(itemKey)
	if err != nil {
		return nil, err
	}
	raw["key"] = wrapped
	return itemKey, nil
}

// rewrapTree re-encrypts every type-2 EncString in a raw item, leaving
// plaintext values and the wrapped item key itself untouched.
func rewrapTree(v any, from, to *crypt.Key) error {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "key" {
				continue
			}
			next, err := rewrapAny(child, from, to)
			if err != nil {
				return fmt.Errorf("rewrap %q: %w", k, err)
			}
			x[k] = next
		}
	case []any:
		for i, child := range x {
			next, err := rewrapAny(child, from, to)
			if err != nil {
				return fmt.Errorf("rewrap [%d]: %w", i, err)
			}
			x[i] = next
		}
	}
	return nil
}

func rewrapAny(v any, from, to *crypt.Key) (any, error) {
	if s, ok := v.(string); ok && store.IsEncString(s) {
		plain, err := from.Decrypt(s)
		if err != nil {
			return nil, err
		}
		return to.Encrypt(plain)
	}
	if err := rewrapTree(v, from, to); err != nil {
		return nil, err
	}
	return v, nil
}

func printItemJSON(id, name, action string) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]string{"id": id, "name": name, "action": action})
}

func itemType(t string) int {
	if t == "note" {
		return 2
	}
	return 1
}

// uriList encrypts login URIs the way official clients do: the URI itself,
// plus uriChecksum = Enc(base64(sha256(uri))) so clients can detect tampering.
func uriList(key *crypt.Key, uris []string) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(uris))
	for _, u := range uris {
		encURI, err := key.Encrypt([]byte(u))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(u))
		encSum, err := key.Encrypt([]byte(base64.StdEncoding.EncodeToString(sum[:])))
		if err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"uri": encURI, "uriChecksum": encSum, "match": nil})
	}
	return out, nil
}

func inferFolder(name string) string {
	if idx := strings.Index(name, "/"); idx > 0 {
		return name[:idx]
	}
	return ""
}

func ensureFolder(ctx context.Context, a *app, name string) (string, error) {
	if name == "" {
		return "", nil
	}
	if id, missing := a.vault.FolderID(name); !missing {
		return id, nil
	}
	enc, err := a.cl.Key.Encrypt([]byte(name))
	if err != nil {
		return "", err
	}
	return a.cl.CreateFolder(ctx, enc)
}

// ---------------------------------------------------------------- list

func listImpl(args []string, requireQuery bool) int {
	fs := newFlags("ls")
	cfgPath := configFlag(fs)
	fresh := freshFlag(fs)
	asJSON := fs.Bool("json", false, "JSON output")
	folder := fs.String("folder", "", "only items in this folder")
	folders := fs.Bool("folders", false, "list folders instead of items")
	fs.BoolVar(folders, "F", false, "list folders instead of items")
	trash := fs.Bool("trash", false, "list the trash instead")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(err)
	}
	query := strings.Join(pos, " ")
	if requireQuery && query == "" {
		return usageError(errors.New("find needs a query"))
	}

	a, err := openApp(context.Background(), *cfgPath, *fresh)
	if err != nil {
		return failPlain(err)
	}

	if *folders {
		folderList := a.vault.ListFolders()
		if query != "" {
			var filtered []store.FolderInfo
			q := strings.ToLower(query)
			for _, f := range folderList {
				if strings.Contains(strings.ToLower(f.Name), q) {
					filtered = append(filtered, f)
				}
			}
			folderList = filtered
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(folderList)
			return exitOK
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "FOLDER\tITEMS")
		for _, f := range folderList {
			fmt.Fprintf(w, "%s\t%d\n", f.Name, f.Count)
		}
		_ = w.Flush()
		return exitOK
	}
	var items []*store.Item
	if *trash {
		for _, it := range a.vault.Trashed() {
			if matches(it, query) {
				items = append(items, it)
			}
		}
	} else {
		items = a.vault.Search(query)
	}
	if *folder != "" {
		var filtered []*store.Item
		for _, it := range items {
			if it.Folder == *folder {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	if *asJSON {
		out := make([]map[string]any, 0, len(items))
		for _, it := range items {
			out = append(out, map[string]any{
				"id":       it.ID,
				"name":     it.Name,
				"username": it.Username,
				"uris":     it.URIs,
				"folder":   it.Folder,
				"updated":  it.Updated,
				"type":     it.Type,
				"deleted":  it.Deleted,
			})
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return exitOK
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tUSERNAME\tURI\tUPDATED")
	for _, it := range items {
		uri := ""
		if len(it.URIs) > 0 {
			uri = it.URIs[0]
		}
		updated := ""
		if !it.Updated.IsZero() {
			updated = it.Updated.Local().Format("2006-01-02")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", it.Name, it.Username, uri, updated)
	}
	_ = w.Flush()
	return exitOK
}

// ---------------------------------------------------------------- rm

func cmdRemove(args []string) int {
	fs := newFlags("rm")
	cfgPath := configFlag(fs)
	yes := fs.Bool("yes", false, "do not ask")
	id := fs.String("id", "", "delete by id instead of name")
	folder := fs.String("folder", "", "delete an empty folder")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(err)
	}
	if *folder != "" {
		if *id != "" || len(pos) != 0 {
			return usageError(errors.New("cannot mix --folder with item names or --id"))
		}
		if strings.TrimSpace(*folder) == "" {
			return usageError(errors.New("folder name must not be empty"))
		}
	} else {
		if *id != "" && len(pos) != 0 {
			return usageError(errors.New("use either names or --id, not both"))
		}
		if *id == "" && len(pos) == 0 {
			return usageError(errors.New("rm needs at least one item name, --id, or --folder"))
		}
		for _, name := range pos {
			if strings.TrimSpace(name) == "" {
				return usageError(errors.New("empty item name"))
			}
		}
	}

	a, err := openApp(context.Background(), *cfgPath, true)
	if err != nil {
		return failPlain(err)
	}

	if *folder != "" {
		f, ok := a.vault.FolderByName(*folder)
		if !ok {
			return a.fail(fmt.Errorf("folder %q not found", *folder))
		}
		if f.Count > 0 {
			plural := "s"
			if f.Count == 1 {
				plural = ""
			}
			return usageError(fmt.Errorf("folder %q is not empty (contains %d item%s); move or remove items first",
				f.Name, f.Count, plural))
		}
		if !*yes {
			if !isTTY(os.Stdin) || !confirmed("delete empty folder %q?", f.Name) {
				return usageError(errors.New("refusing to delete folder without --yes"))
			}
		}
		if err := a.cl.DeleteFolder(context.Background(), f.ID); err != nil {
			return a.fail(err)
		}
		fmt.Printf("removed folder %s\n", f.Name)
		return exitOK
	}

	var targets []*store.Item
	if *id != "" {
		item, err := a.lookupForDelete(*id, "")
		if err != nil {
			return a.fail(err)
		}
		targets = append(targets, item)
	} else {
		for _, name := range pos {
			item, err := a.lookupForDelete("", name)
			if err != nil {
				return a.fail(err)
			}
			targets = append(targets, item)
		}
	}
	if !*yes {
		if !isTTY(os.Stdin) || !confirmed("delete %d item(s)?", len(targets)) {
			return usageError(errors.New("refusing to delete without --yes"))
		}
	}
	for _, item := range targets {
		if item.Deleted {
			fmt.Printf("already in the trash: %s\n", item.Name)
			continue
		}
		if err := a.cl.TrashCipher(context.Background(), item.ID); err != nil {
			return a.fail(err)
		}
		fmt.Printf("trashed %s\n", item.Name)
	}
	return exitOK
}

// lookupForDelete resolves a live item; anything already in the trash is not a
// valid target.
func (a *app) lookupForDelete(id, name string) (*store.Item, error) {
	if id != "" {
		return a.vault.FindByID(id)
	}
	return a.vault.Find(name)
}

// ---------------------------------------------------------------- mv

func cmdMove(args []string) int {
	fs := newFlags("mv")
	cfgPath := configFlag(fs)
	id := fs.String("id", "", "rename by id instead of name")
	var folder optString
	fs.Var(&folder, "folder", "move to this folder")
	asJSON := fs.Bool("json", false, "JSON output")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(err)
	}
	var oldName, newName string
	if *id == "" {
		if len(pos) == 2 {
			oldName = pos[0]
			newName = pos[1]
		} else if len(pos) == 1 && folder.set {
			oldName = pos[0]
		} else {
			return usageError(errors.New("mv requires either a new name or --folder\n  e.g.: vlt mv api/old api/new\n        vlt mv api/foo --folder api"))
		}
		if strings.TrimSpace(oldName) == "" {
			return usageError(errors.New("empty item name"))
		}
	} else {
		if len(pos) == 1 {
			newName = pos[0]
		} else if len(pos) == 0 && folder.set {
			// newName will be filled from item.Name
		} else {
			return usageError(errors.New("mv --id requires a new name or --folder"))
		}
	}
	if newName != "" && strings.TrimSpace(newName) == "" {
		return usageError(errors.New("new name must not be empty"))
	}

	a, err := openApp(context.Background(), *cfgPath, true)
	if err != nil {
		return failPlain(err)
	}
	var item *store.Item
	if *id != "" {
		item, err = a.vault.FindByID(*id)
	} else {
		item, err = a.vault.Find(oldName)
	}
	if err != nil {
		return a.fail(err)
	}
	if newName == "" {
		newName = item.Name
	}
	if item.Name != newName {
		if other, err := a.vault.Find(newName); err == nil && other.ID != item.ID {
			return usageError(fmt.Errorf("an item named %q already exists", newName))
		}
	}

	raw, err := store.CloneRaw(item.Raw)
	if err != nil {
		return a.fail(err)
	}
	itemKey, err := itemKeyForUpdate(a.cl.Key, raw)
	if err != nil {
		return a.fail(err)
	}
	enc, err := itemKey.Encrypt([]byte(newName))
	if err != nil {
		return a.fail(err)
	}
	raw["name"] = enc
	raw["encryptedFor"] = a.vault.UID
	if folder.set {
		if folder.val == "" {
			raw["folderId"] = nil
		} else {
			fid, err := ensureFolder(context.Background(), a, folder.val)
			if err != nil {
				return a.fail(err)
			}
			raw["folderId"] = fid
		}
	}
	if _, err := a.cl.UpdateCipher(context.Background(), item.ID, raw); err != nil {
		return a.fail(err)
	}
	if *asJSON {
		action := "renamed"
		if item.Name == newName && folder.set {
			action = "moved"
		}
		printItemJSON(item.ID, newName, action)
	} else {
		if item.Name == newName && folder.set {
			if folder.val == "" {
				fmt.Printf("moved %s -> (no folder)\n", item.Name)
			} else {
				fmt.Printf("moved %s -> folder %s\n", item.Name, folder.val)
			}
		} else if folder.set {
			if folder.val == "" {
				fmt.Printf("renamed %s -> %s (no folder)\n", item.Name, newName)
			} else {
				fmt.Printf("renamed %s -> %s (folder %s)\n", item.Name, newName, folder.val)
			}
		} else {
			fmt.Printf("renamed %s -> %s\n", item.Name, newName)
		}
	}
	return exitOK
}

// ---------------------------------------------------------------- restore / trash

func cmdRestore(args []string) int {
	fs := newFlags("restore")
	cfgPath := configFlag(fs)
	id := fs.String("id", "", "restore by id")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(err)
	}
	if *id != "" && len(pos) != 0 {
		return usageError(errors.New("use either names or --id, not both"))
	}
	if *id == "" && len(pos) == 0 {
		return usageError(errors.New("restore needs at least one item name, or --id"))
	}
	a, err := openApp(context.Background(), *cfgPath, true)
	if err != nil {
		return failPlain(err)
	}
	var targets []*store.Item
	if *id != "" {
		item, err := a.vault.FindTrashedByID(*id)
		if err != nil {
			return a.fail(err)
		}
		targets = append(targets, item)
	} else {
		for _, name := range pos {
			item, err := a.vault.FindTrashed(name)
			if err != nil {
				return a.fail(err)
			}
			targets = append(targets, item)
		}
	}
	for _, item := range targets {
		if err := a.cl.RestoreCipher(context.Background(), item.ID); err != nil {
			return a.fail(err)
		}
		fmt.Printf("restored %s\n", item.Name)
	}
	return exitOK
}

func cmdTrash(args []string) int {
	fs := newFlags("trash")
	cfgPath := configFlag(fs)
	fresh := freshFlag(fs)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	a, err := openApp(context.Background(), *cfgPath, *fresh)
	if err != nil {
		return failPlain(err)
	}
	items := a.vault.Trashed()
	if *asJSON {
		out := make([]map[string]any, 0, len(items))
		for _, it := range items {
			out = append(out, map[string]any{
				"id":        it.ID,
				"name":      it.Name,
				"username":  it.Username,
				"folder":    it.Folder,
				"deletedAt": it.DeletedAt,
			})
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return exitOK
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tUSERNAME\tDELETED")
	for _, it := range items {
		at := ""
		if !it.DeletedAt.IsZero() {
			at = it.DeletedAt.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", it.Name, it.Username, at)
	}
	_ = w.Flush()
	return exitOK
}

func matches(it *store.Item, query string) bool {
	if query == "" {
		return true
	}
	q := strings.ToLower(query)
	return strings.Contains(strings.ToLower(it.Name), q) ||
		strings.Contains(strings.ToLower(it.Username), q) ||
		strings.Contains(strings.ToLower(strings.Join(it.URIs, " ")), q)
}

// ---------------------------------------------------------------- run

func cmdRun(args []string) int {
	fs := newFlags("run")
	cfgPath := configFlag(fs)
	fresh := freshFlag(fs)
	var envs stringList
	fs.Var(&envs, "env", "KEY=<name>.<field> (repeatable)")
	cmdArgs, err := parseArgs(fs, args)
	if err != nil {
		return usageError(err)
	}
	if len(cmdArgs) == 0 {
		return usageError(errors.New("run needs a command after --"))
	}
	a, err := openApp(context.Background(), *cfgPath, *fresh)
	if err != nil {
		return failPlain(err)
	}
	extra := make([]string, 0, len(envs))
	for _, spec := range envs {
		key, ref, ok := strings.Cut(spec, "=")
		if !ok || key == "" || ref == "" {
			return usageError(fmt.Errorf("invalid --env %q; want KEY=<name>.<field>", spec))
		}
		name, field, ok := splitRef(ref)
		if !ok {
			return usageError(fmt.Errorf("invalid --env %q; want KEY=<name>.<field>", spec))
		}
		item, err := a.find(context.Background(), func(v *store.Vault) (*store.Item, error) { return v.Find(name) })
		if err != nil {
			return a.fail(err)
		}
		val, err := itemField(item, field)
		if err != nil {
			return a.fail(err)
		}
		a.red.Add(val)
		extra = append(extra, key+"="+val)
	}
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = append(os.Environ(), extra...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return a.fail(err)
	}
	return exitOK
}

func splitRef(ref string) (name, field string, ok bool) {
	i := strings.LastIndex(ref, ".")
	if i < 0 {
		// "name" is shorthand for "name.password".
		if ref == "" {
			return "", "", false
		}
		return ref, "password", true
	}
	if i == 0 || i == len(ref)-1 {
		return "", "", false
	}
	return ref[:i], ref[i+1:], true
}

// ---------------------------------------------------------------- doctor / lock

func cmdDoctor(args []string) int {
	fs := newFlags("doctor")
	cfgPath := configFlag(fs)
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	a, err := openApp(context.Background(), *cfgPath, true)
	if err != nil {
		return failPlain(err)
	}
	fmt.Printf("config: %s (ok)\n", a.cfg.Path)
	serverCfg, err := a.cl.Config(context.Background())
	if err != nil {
		fmt.Printf("server: %s (cannot read /api/config: %v)\n", a.cfg.Server, err)
	} else {
		fmt.Printf("server: %s (%s %s)\n", a.cfg.Server, serverCfg.Server.Name, serverCfg.Version)
	}
	fmt.Printf("auth:   %s (user %s)\n", a.cfg.Email, a.vault.UID)
	switch {
	case a.freshLogin:
		fmt.Printf("cache:  none (logged in just now)\n")
	default:
		fmt.Printf("cache:  %s (hit)\n", a.cache)
	}
	if a.vaultHit {
		fmt.Printf("vault:  %s (hit)\n", secret.VaultPath(a.cache))
	} else {
		fmt.Printf("vault:  downloaded just now\n")
	}
	fmt.Printf("items:  %d, folders: %d\n", len(a.vault.Items), len(a.vault.Folders))
	return exitOK
}

func cmdLock(args []string) int {
	fs := newFlags("lock")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	cache := secret.CachePath()
	if err := errors.Join(secret.ClearCache(cache), secret.ClearVault(secret.VaultPath(cache))); err != nil {
		return failPlain(err)
	}
	fmt.Println("token and vault cache cleared")
	return exitOK
}

// ---------------------------------------------------------------- helpers

func freshFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("fresh", false, "ask the server for changes even if the local copy was just confirmed")
}

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", "", "configuration file (default: ~/.secrets/vlt.env)")
}

func itemField(it *store.Item, f string) (string, error) {
	switch f {
	case "name":
		return it.Name, nil
	case "username":
		return it.Username, nil
	case "password":
		return it.Password, nil
	case "notes", "note":
		return it.Notes, nil
	case "uri":
		if len(it.URIs) == 0 {
			return "", nil
		}
		return it.URIs[0], nil
	case "totp-secret":
		if it.TOTP == "" {
			return "", errors.New("item has no TOTP secret")
		}
		return it.TOTP, nil
	case "totp", "otp":
		if it.TOTP == "" {
			return "", errors.New("item has no TOTP secret")
		}
		cfg, err := totp.Parse(it.TOTP)
		if err != nil {
			return "", err
		}
		return cfg.Code(time.Now()), nil
	default:
		if cf, ok := it.GetField(f); ok {
			return cf.Value, nil
		}
		return "", fmt.Errorf("unknown field %q; use name, username, password, totp, totp-secret, uri, notes, or a custom field name", f)
	}
}

func isSecretField(f string, it *store.Item) bool {
	switch f {
	case "password", "totp", "otp", "totp-secret", "notes", "note":
		return true
	}
	if it != nil {
		if cf, ok := it.GetField(f); ok && cf.Type == 1 {
			return true
		}
	}
	return false
}

type customFieldArg struct {
	Type  int // 0 = text, 1 = hidden
	Name  string
	Value string
}

func parseCustomFieldArgs(textFields, hiddenFields []string) ([]customFieldArg, error) {
	var out []customFieldArg
	for _, spec := range textFields {
		k, v, ok := strings.Cut(spec, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --field %q; want name=value", spec)
		}
		out = append(out, customFieldArg{Type: 0, Name: strings.TrimSpace(k), Value: v})
	}
	for _, spec := range hiddenFields {
		k, v, ok := strings.Cut(spec, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --field-hidden %q; want name=value", spec)
		}
		out = append(out, customFieldArg{Type: 1, Name: strings.TrimSpace(k), Value: v})
	}
	return out, nil
}

func applyCustomFields(itemKey *crypt.Key, raw map[string]any, fields []customFieldArg) error {
	if len(fields) == 0 {
		return nil
	}
	var existingList []any
	if l, ok := raw["fields"].([]any); ok {
		existingList = l
	}

	var updated []any
	applied := make(map[string]bool)

	for _, rawItem := range existingList {
		m, ok := rawItem.(map[string]any)
		if !ok {
			updated = append(updated, rawItem)
			continue
		}
		nameStr, _ := m["name"].(string)
		var decName string
		var err error
		if store.IsEncString(nameStr) {
			decName, err = itemKey.DecryptString(nameStr)
			if err != nil {
				updated = append(updated, rawItem)
				continue
			}
		} else {
			decName = nameStr
		}

		matchedIndex := -1
		for i := len(fields) - 1; i >= 0; i-- {
			if strings.EqualFold(fields[i].Name, decName) {
				matchedIndex = i
				break
			}
		}

		if matchedIndex >= 0 {
			arg := fields[matchedIndex]
			applied[strings.ToLower(arg.Name)] = true
			if arg.Value == "" {
				// empty value deletes the field
				continue
			}
			encName, err := itemKey.Encrypt([]byte(arg.Name))
			if err != nil {
				return err
			}
			encVal, err := itemKey.Encrypt([]byte(arg.Value))
			if err != nil {
				return err
			}
			m["name"] = encName
			m["value"] = encVal
			m["type"] = float64(arg.Type)
			updated = append(updated, m)
		} else {
			updated = append(updated, m)
		}
	}

	for _, arg := range fields {
		if applied[strings.ToLower(arg.Name)] {
			continue
		}
		applied[strings.ToLower(arg.Name)] = true
		if arg.Value == "" {
			continue
		}
		encName, err := itemKey.Encrypt([]byte(arg.Name))
		if err != nil {
			return err
		}
		encVal, err := itemKey.Encrypt([]byte(arg.Value))
		if err != nil {
			return err
		}
		updated = append(updated, map[string]any{
			"type":     float64(arg.Type),
			"name":     encName,
			"value":    encVal,
			"linkedId": nil,
		})
	}

	raw["fields"] = updated
	return nil
}

func readInput(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return "", err
	}
	return trimNewline(string(b)), nil
}

func readFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by group or others; chmod 600 it first", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return trimNewline(string(b)), nil
}

func trimNewline(s string) string {
	s = strings.TrimSuffix(s, "\n")
	return strings.TrimSuffix(s, "\r")
}

func generatePassword(n int) (string, error) {
	if n < 12 {
		return "", errors.New("--length must be at least 12")
	}
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) < 256-(256%len(alphabet)) {
				out = append(out, alphabet[int(b)%len(alphabet)])
				if len(out) == n {
					break
				}
			}
		}
	}
	return string(out), nil
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func confirmed(format string, args ...any) bool {
	fmt.Printf(format+" [y/N] ", args...)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

func usageError(err error) int {
	fmt.Fprintf(os.Stderr, "vlt: %v\n", err)
	return exitUsage
}

func failPlain(err error) int {
	fmt.Fprintf(os.Stderr, "vlt: %v\n", err)
	return classify(err)
}
