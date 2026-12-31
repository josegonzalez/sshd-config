package lint

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

type status int

const (
	supported status = iota
	// deprecated keywords are accepted and ignored by sshd, which logs that
	// they are deprecated.
	deprecated
	// ignored keywords are accepted and silently ignored by sshd.
	ignored
	// unsupported keywords exist but are compiled out of the Debian and
	// Ubuntu builds; sshd logs "Unsupported option" and ignores them.
	unsupported
	// alias keywords are old names that sshd still maps to a newer keyword.
	alias
)

// matchNever and matchAlways are values for keyword.matchSince.
const (
	matchNever  = -1
	matchAlways = 0
)

// checkFunc validates a directive's arguments; args is never empty.
type checkFunc func(d *Distro, args []string) error

type keyword struct {
	name string
	// since is the oldest supported OpenSSH version (major*100+minor) that
	// accepts the keyword; 0 means every supported release does.
	since int
	// matchSince is matchNever, matchAlways or the oldest OpenSSH version
	// that accepts the keyword inside a Match block.
	matchSince int
	// repeatable keywords add to their earlier values; for every other
	// keyword sshd keeps only the first value it sees.
	repeatable bool
	status     status
	target     string // the keyword an alias stands for
	check      checkFunc
	// choices, when set, gives the accepted values; def derives check from it.
	choices *choice
	// values lists the accepted values for completion and hover.
	values []string
	// algos, when set, gives the algorithm names the keyword accepts on a
	// release; def derives check from it.
	algos func(*Distro) []string
	// skipDash skips checking names in a list starting with "-", as sshd
	// does for this keyword.
	skipDash bool
}

func (k *keyword) availableOn(d *Distro) bool { return d.version >= k.since }

func (k *keyword) allowedInMatch(d *Distro) bool {
	return k.matchSince != matchNever && d.version >= k.matchSince
}

// Scopes, as given by SSHCFG_GLOBAL / SSHCFG_ALL in servconf.
const (
	global = matchNever
	all    = matchAlways
)

var keywords = map[string]*keyword{}

func def(k keyword) {
	if k.choices != nil {
		k.check = k.choices.check
		k.values = k.choices.values
	}
	if k.algos != nil {
		k.check = algorithms(k.algos, k.skipDash)
	}
	keywords[strings.ToLower(k.name)] = &k
}

func lookupKeyword(name string) *keyword {
	return keywords[strings.ToLower(name)]
}

func init() {
	for _, k := range []keyword{
		{name: "AcceptEnv", matchSince: all, repeatable: true, check: listOf(acceptEnvName)},
		{name: "AddressFamily", matchSince: global, choices: oneOf(true, "any", "inet", "inet6")},
		{name: "AllowAgentForwarding", matchSince: all, choices: flag},
		{name: "AllowGroups", matchSince: all, repeatable: true, check: anyArgs},
		{name: "AllowStreamLocalForwarding", matchSince: all, choices: forwarding},
		{name: "AllowTcpForwarding", matchSince: all, choices: forwarding},
		{name: "AllowUsers", matchSince: all, repeatable: true, check: anyArgs},
		{name: "AuthenticationMethods", matchSince: all, check: authenticationMethods},
		{name: "AuthorizedKeysCommand", matchSince: all, check: anyArgs},
		{name: "AuthorizedKeysCommandUser", matchSince: all, check: single},
		{name: "AuthorizedKeysFile", matchSince: all, check: anyArgs},
		{name: "AuthorizedPrincipalsCommand", matchSince: all, check: anyArgs},
		{name: "AuthorizedPrincipalsCommandUser", matchSince: all, check: single},
		{name: "AuthorizedPrincipalsFile", matchSince: all, check: single},
		{name: "Banner", matchSince: all, check: single},
		{name: "CASignatureAlgorithms", matchSince: all, algos: func(d *Distro) []string { return d.caSig }, skipDash: true},
		{name: "ChannelTimeout", since: 902, matchSince: all, check: anyArgs},
		{name: "ChrootDirectory", matchSince: all, check: single},
		{name: "Ciphers", matchSince: global, algos: func(*Distro) []string { return ciphers }, skipDash: true},
		{name: "ClientAliveCountMax", matchSince: all, check: integer(0)},
		{name: "ClientAliveInterval", matchSince: all, check: timeSpec},
		{name: "Compression", matchSince: global, choices: oneOf(true, "yes", "delayed", "no")},
		{name: "DebianBanner", matchSince: global, choices: flag},
		{name: "DenyGroups", matchSince: all, repeatable: true, check: anyArgs},
		{name: "DenyUsers", matchSince: all, repeatable: true, check: anyArgs},
		{name: "DisableForwarding", matchSince: all, choices: flag},
		{name: "ExposeAuthInfo", matchSince: all, choices: flag},
		{name: "FingerprintHash", matchSince: global, choices: oneOf(true, "md5", "sha256")},
		{name: "ForceCommand", matchSince: all, check: anyArgs},
		{name: "GatewayPorts", matchSince: all, choices: oneOf(true, "clientspecified", "yes", "no")},
		{name: "GSSAPIAuthentication", matchSince: all, choices: flag},
		{name: "GSSAPICleanupCredentials", matchSince: global, choices: flag},
		{name: "GSSAPIKexAlgorithms", matchSince: global, algos: func(*Distro) []string { return gssKex }, skipDash: false},
		{name: "GSSAPIKeyExchange", matchSince: global, choices: flag},
		{name: "GSSAPIStoreCredentialsOnRekey", matchSince: global, choices: flag},
		{name: "GSSAPIStrictAcceptorCheck", matchSince: global, choices: flag},
		{name: "HostbasedAcceptedAlgorithms", matchSince: all, algos: func(d *Distro) []string { return d.keySig }, skipDash: true},
		{name: "HostbasedAuthentication", matchSince: all, choices: flag},
		{name: "HostbasedUsesNameFromPacketOnly", matchSince: all, choices: flag},
		{name: "HostCertificate", matchSince: global, repeatable: true, check: single},
		{name: "HostKey", matchSince: global, repeatable: true, check: single},
		{name: "HostKeyAgent", matchSince: global, check: single},
		{name: "HostKeyAlgorithms", matchSince: global, algos: func(d *Distro) []string { return d.keySig }, skipDash: true},
		{name: "IgnoreRhosts", matchSince: all, choices: oneOf(true, "yes", "no", "shosts-only")},
		{name: "IgnoreUserKnownHosts", matchSince: global, choices: flag},
		{name: "Include", matchSince: all, repeatable: true, check: anyArgs},
		{name: "IPQoS", matchSince: all, check: argCount(1, 2)},
		{name: "KbdInteractiveAuthentication", matchSince: all, choices: flag},
		{name: "KerberosAuthentication", matchSince: all, choices: flag},
		{name: "KerberosOrLocalPasswd", matchSince: global, choices: flag},
		{name: "KerberosTicketCleanup", matchSince: global, choices: flag},
		{name: "KexAlgorithms", matchSince: global, algos: func(d *Distro) []string { return concat(d.kex, gssKex) }, skipDash: true},
		{name: "ListenAddress", matchSince: global, repeatable: true, check: listenAddress},
		{name: "LoginGraceTime", matchSince: global, check: timeSpec},
		{name: "LogLevel", matchSince: all, choices: oneOf(true, "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3")},
		{name: "LogVerbose", matchSince: all, check: anyArgs},
		{name: "MACs", matchSince: global, algos: func(*Distro) []string { return macs }, skipDash: true},
		{name: "Match", matchSince: all, repeatable: true},
		{name: "MaxAuthTries", matchSince: all, check: integer(0)},
		{name: "MaxSessions", matchSince: all, check: integer(0)},
		{name: "MaxStartups", matchSince: global, check: maxStartups},
		{name: "ModuliFile", matchSince: global, check: single},
		{name: "PAMServiceName", since: 1000, matchSince: all, check: single},
		{name: "PasswordAuthentication", matchSince: all, choices: flag},
		{name: "PermitEmptyPasswords", matchSince: all, choices: flag},
		{name: "PermitListen", matchSince: all, check: anyArgs},
		{name: "PermitOpen", matchSince: all, check: anyArgs},
		{name: "PermitRootLogin", matchSince: all, choices: oneOf(true, "yes", "no", "prohibit-password", "without-password", "forced-commands-only")},
		{name: "PermitTTY", matchSince: all, choices: flag},
		{name: "PermitTunnel", matchSince: all, choices: oneOf(false, "yes", "no", "point-to-point", "ethernet")},
		{name: "PermitUserEnvironment", matchSince: global, check: single},
		{name: "PermitUserRC", matchSince: all, choices: flag},
		{name: "PerSourceMaxStartups", matchSince: global, check: perSourceMaxStartups},
		{name: "PerSourceNetBlockSize", matchSince: global, check: perSourceNetBlockSize},
		{name: "PerSourcePenalties", since: 1000, matchSince: global, check: anyArgs},
		{name: "PerSourcePenaltyExemptList", since: 1000, matchSince: global, check: single},
		{name: "PidFile", matchSince: global, check: single},
		{name: "Port", matchSince: global, repeatable: true, check: port},
		{name: "PrintLastLog", matchSince: global, choices: flag},
		{name: "PrintMotd", matchSince: global, choices: flag},
		{name: "PubkeyAcceptedAlgorithms", matchSince: all, algos: func(d *Distro) []string { return d.keySig }, skipDash: true},
		{name: "PubkeyAuthentication", matchSince: all, choices: flag},
		{name: "PubkeyAuthOptions", matchSince: all, check: pubkeyAuthOptions},
		{name: "RDomain", matchSince: all, check: single},
		{name: "RefuseConnection", since: 1000, matchSince: all, choices: flag},
		{name: "RekeyLimit", matchSince: all, check: rekeyLimit},
		{name: "RequiredRSASize", since: 902, matchSince: all, check: integer(0)},
		{name: "RevokedKeys", matchSince: all, check: anyArgs},
		{name: "SecurityKeyProvider", matchSince: global, check: single},
		{name: "SetEnv", matchSince: all, check: listOf(setEnvValue)},
		{name: "SshdAuthPath", since: 1000, matchSince: global, check: single},
		{name: "SshdSessionPath", since: 1000, matchSince: global, check: single},
		{name: "StreamLocalBindMask", matchSince: all, check: octalMask},
		{name: "StreamLocalBindUnlink", matchSince: all, choices: flag},
		{name: "StrictModes", matchSince: global, choices: flag},
		{name: "Subsystem", matchSince: 906, repeatable: true, check: subsystem},
		{name: "SyslogFacility", matchSince: global, choices: oneOf(true, "DAEMON", "USER", "AUTH", "AUTHPRIV", "LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7")},
		{name: "TCPKeepAlive", matchSince: global, choices: flag},
		{name: "TrustedUserCAKeys", matchSince: all, check: single},
		{name: "UnusedConnectionTimeout", since: 902, matchSince: all, check: timeOrNone},
		{name: "UseDNS", matchSince: global, choices: flag},
		{name: "UsePAM", matchSince: global, choices: flag},
		{name: "VersionAddendum", matchSince: global, check: anyArgs},
		{name: "X11DisplayOffset", matchSince: all, check: integer(0)},
		{name: "X11Forwarding", matchSince: all, choices: flag},
		{name: "X11UseLocalhost", matchSince: all, choices: flag},
		{name: "XAuthLocation", matchSince: global, check: single},

		// Old names sshd still maps to current keywords.
		{name: "ChallengeResponseAuthentication", matchSince: all, status: alias, target: "KbdInteractiveAuthentication"},
		{name: "SKeyAuthentication", matchSince: all, status: alias, target: "KbdInteractiveAuthentication"},
		{name: "DSAAuthentication", matchSince: global, status: alias, target: "PubkeyAuthentication"},
		{name: "HostDSAKey", matchSince: global, repeatable: true, status: alias, target: "HostKey"},
		{name: "HostbasedAcceptedKeyTypes", matchSince: all, status: alias, target: "HostbasedAcceptedAlgorithms"},
		{name: "PubkeyAcceptedKeyTypes", matchSince: all, status: alias, target: "PubkeyAcceptedAlgorithms"},
		{name: "KeepAlive", matchSince: global, status: alias, target: "TCPKeepAlive"},
		{name: "GSSAPICleanupCreds", matchSince: global, status: alias, target: "GSSAPICleanupCredentials"},

		// Accepted but deprecated: sshd logs a message and ignores them.
		{name: "AuthorizedKeysFile2", matchSince: all, status: deprecated},
		{name: "CheckMail", matchSince: global, status: deprecated},
		{name: "KeyRegenerationInterval", matchSince: global, status: deprecated},
		{name: "PAMAuthenticationViaKbdInt", matchSince: global, status: deprecated},
		{name: "PermitBlacklistedKeys", matchSince: global, status: deprecated},
		{name: "ReverseMappingCheck", matchSince: global, status: deprecated},
		{name: "RhostsAuthentication", matchSince: global, status: deprecated},
		{name: "RhostsRSAAuthentication", matchSince: all, status: deprecated},
		{name: "RSAAuthentication", matchSince: all, status: deprecated},
		{name: "ServerKeyBits", matchSince: global, status: deprecated},
		{name: "UseLogin", matchSince: global, status: deprecated},
		{name: "UsePrivilegeSeparation", matchSince: global, status: deprecated},
		{name: "VerifyReverseMapping", matchSince: global, status: deprecated},
		{name: "Protocol", matchSince: global, status: ignored},

		// Compiled out of the Debian and Ubuntu packages.
		{name: "AFSTokenPassing", matchSince: global, status: unsupported},
		{name: "GSSAPIUseSessionCredCache", matchSince: global, status: unsupported},
		{name: "GSSUseSessionCCache", matchSince: global, status: unsupported},
		{name: "KerberosGetAFSToken", matchSince: global, status: unsupported},
		{name: "KerberosTgtPassing", matchSince: global, status: unsupported},
	} {
		def(k)
	}
}

// canonical returns the keyword a directive is validated as: the target of an
// alias, or the keyword itself.
func canonical(k *keyword) *keyword {
	if k.status == alias {
		return lookupKeyword(k.target)
	}
	return k
}

// --- value checks ---

// checkError is a value check failure with where it applies: arg is the
// argument index (-1 for the whole value), to the last argument of a range
// of extra arguments, and name the index of an algorithm name in the
// argument (-1 for the whole argument).
type checkError struct {
	msg  string
	arg  int
	to   int
	name int
	// unsupported marks a name the release doesn't support.
	unsupported bool
	// warn marks a value sshd accepts but probably does not mean what it
	// says.
	warn bool
}

func (e *checkError) Error() string { return e.msg }

func valueErr(format string, a ...any) error {
	return &checkError{msg: fmt.Sprintf(format, a...), arg: -1, name: -1}
}

func argErr(i int, format string, a ...any) error {
	return &checkError{msg: fmt.Sprintf(format, a...), arg: i, name: -1}
}

// extraErr is for too many arguments: from the first extra one to the last.
func extraErr(first, n int, format string, a ...any) error {
	return &checkError{msg: fmt.Sprintf(format, a...), arg: first, to: n - 1, name: -1}
}

func argCount(min, max int) checkFunc {
	return func(_ *Distro, args []string) error {
		if len(args) < min || (max > 0 && len(args) > max) {
			msg := fmt.Sprintf("expected %d to %d arguments, got %d", min, max, len(args))
			if min == max {
				msg = fmt.Sprintf("expected %d argument(s), got %d", min, len(args))
			}
			if max > 0 && len(args) > max {
				return extraErr(max, len(args), "%s", msg)
			}
			return valueErr("%s", msg)
		}
		return nil
	}
}

var (
	single  = argCount(1, 1)
	anyArgs = argCount(1, 0)
)

func one(args []string) (string, error) {
	if len(args) != 1 {
		return "", extraErr(1, len(args), "expected 1 argument, got %d", len(args))
	}
	return args[0], nil
}

// choice is a keyword's fixed set of accepted values.
type choice struct {
	values []string
	check  checkFunc
}

func oneOf(ignoreCase bool, values ...string) *choice {
	return &choice{values: values, check: func(_ *Distro, args []string) error {
		v, err := one(args)
		if err != nil {
			return err
		}
		for _, want := range values {
			if v == want || (ignoreCase && strings.EqualFold(v, want)) {
				return nil
			}
		}
		return argErr(0, "expected one of %s, got %q", strings.Join(values, ", "), v)
	}}
}

var (
	flag       = oneOf(true, "yes", "no")
	forwarding = oneOf(true, "yes", "all", "no", "local", "remote")
)

func integer(min int) checkFunc {
	return func(_ *Distro, args []string) error {
		v, err := one(args)
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return argErr(0, "expected an integer, got %q", v)
		}
		if n < min {
			return argErr(0, "expected an integer of at least %d, got %d", min, n)
		}
		return nil
	}
}

// timeRe matches sshd's time format: a number, or one or more number+unit
// pairs such as 1h30m (units s, m, h, d, w; any case).
var timeRe = regexp.MustCompile(`^([0-9]+[sSmMhHdDwW]?)+$`)

func timeSpec(_ *Distro, args []string) error {
	v, err := one(args)
	if err != nil {
		return err
	}
	if !timeRe.MatchString(v) {
		return argErr(0, "expected a time such as 30, 30s, 5m or 1h30m, got %q", v)
	}
	return nil
}

func timeOrNone(d *Distro, args []string) error {
	if len(args) == 1 && strings.EqualFold(args[0], "none") {
		return nil
	}
	return timeSpec(d, args)
}

func port(_ *Distro, args []string) error {
	v, err := one(args)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return argErr(0, "expected a port number from 1 to 65535, got %q", v)
	}
	return nil
}

func listOf(each func(string) error) checkFunc {
	return func(_ *Distro, args []string) error {
		for i, a := range args {
			if err := each(a); err != nil {
				return argErr(i, "%v", err)
			}
		}
		return nil
	}
}

func acceptEnvName(v string) error {
	if strings.Contains(v, "=") {
		return fmt.Errorf("invalid environment variable name %q", v)
	}
	return nil
}

func setEnvValue(v string) error {
	if !strings.Contains(v, "=") {
		return fmt.Errorf("expected NAME=VALUE, got %q", v)
	}
	return nil
}

// algorithms validates a comma-separated algorithm list against the names the
// release supports. A list may start with "+" (append to the default), "-"
// (remove from the default) or "^" (put at the front of the default), and may
// use * and ? wildcards. With skipDash, a "-" list's names aren't checked,
// as sshd doesn't check them for most algorithm keywords.
func algorithms(supported func(*Distro) []string, skipDash bool) checkFunc {
	return func(d *Distro, args []string) error {
		v, err := one(args)
		if err != nil {
			return err
		}
		if skipDash && strings.HasPrefix(v, "-") {
			return nil
		}
		names := supported(d)
		for i, name := range algoNames(v) {
			if name == "" {
				return &checkError{msg: fmt.Sprintf("empty algorithm name in %q", v), name: i}
			}
			if !algoKnown(name, names) {
				return &checkError{msg: fmt.Sprintf("%q is not supported on %s", name, d.Name), name: i, unsupported: true}
			}
		}
		return nil
	}
}

func algoNames(v string) []string {
	return strings.Split(strings.TrimLeft(v, "+-^"), ",")
}

func algoKnown(name string, supported []string) bool {
	wildcard := strings.ContainsAny(name, "*?")
	for _, s := range supported {
		if s == name {
			return true
		}
		if wildcard {
			if ok, _ := path.Match(name, s); ok {
				return true
			}
		}
	}
	return false
}

var authMethods = map[string]bool{
	"publickey": true, "password": true, "keyboard-interactive": true,
	"hostbased": true, "gssapi-with-mic": true, "none": true,
}

// authenticationMethods validates "any" or one or more comma-separated method
// lists, each method optionally followed by ":submethod" (e.g.
// keyboard-interactive:pam).
func authenticationMethods(_ *Distro, args []string) error {
	for i, a := range args {
		if a == "any" {
			if len(args) > 1 {
				return argErr(i, `"any" must appear alone`)
			}
			continue
		}
		for _, m := range strings.Split(a, ",") {
			method, _, _ := strings.Cut(m, ":")
			if !authMethods[method] {
				return argErr(i, "unknown authentication method %q", m)
			}
		}
	}
	return nil
}

func listenAddress(_ *Distro, args []string) error {
	switch {
	case len(args) == 1:
		return nil
	case len(args) == 3 && args[1] == "rdomain":
		return nil
	}
	return valueErr("expected an address, optionally followed by \"rdomain <domain>\"")
}

// maxStartups validates "N" or "start:rate:full".
func maxStartups(_ *Distro, args []string) error {
	v, err := one(args)
	if err != nil {
		return err
	}
	parts := strings.Split(v, ":")
	nums := make([]int, len(parts))
	for i, p := range parts {
		if nums[i], err = strconv.Atoi(p); err != nil {
			return argErr(0, "expected N or start:rate:full, got %q", v)
		}
	}
	switch len(nums) {
	case 1:
		if nums[0] > 0 {
			return nil
		}
	case 3:
		start, rate, full := nums[0], nums[1], nums[2]
		if start > 0 && full > 0 && start <= full && rate >= 1 && rate <= 100 {
			return nil
		}
	}
	return argErr(0, "expected N or start:rate:full (start <= full, rate 1-100), got %q", v)
}

func perSourceMaxStartups(d *Distro, args []string) error {
	if len(args) == 1 && args[0] == "none" {
		return nil
	}
	if err := integer(1)(d, args); err != nil {
		return valueErr("expected \"none\" or a positive integer, got %q", strings.Join(args, " "))
	}
	return nil
}

func perSourceNetBlockSize(_ *Distro, args []string) error {
	v, err := one(args)
	if err != nil {
		return err
	}
	v4, v6, hasV6 := strings.Cut(v, ":")
	n4, err4 := strconv.Atoi(v4)
	ok := err4 == nil && n4 >= 0 && n4 <= 32
	if hasV6 {
		n6, err6 := strconv.Atoi(v6)
		ok = ok && err6 == nil && n6 >= 0 && n6 <= 128
	}
	if !ok {
		return argErr(0, "expected IPv4 prefix length (0-32), optionally followed by :IPv6 prefix length (0-128), got %q", v)
	}
	return nil
}

func pubkeyAuthOptions(_ *Distro, args []string) error {
	for i, a := range args {
		switch a {
		case "none", "touch-required", "verify-required":
		default:
			return argErr(i, "expected none, touch-required or verify-required, got %q", a)
		}
	}
	return nil
}

// scaledRe matches sshd's scan_scaled sizes such as 1G or 512M.
var scaledRe = regexp.MustCompile(`^[0-9]+[KkMmGgTtPpEe]?$`)

func rekeyLimit(d *Distro, args []string) error {
	if len(args) > 2 {
		return valueErr("expected a data limit and an optional time limit")
	}
	if args[0] != "default" {
		if !scaledRe.MatchString(args[0]) {
			return valueErr("expected \"default\" or a size such as 1G, got %q", args[0])
		}
		if n, err := strconv.Atoi(args[0]); err == nil && n != 0 && n < 16 {
			return valueErr("data limit %q is too small", args[0])
		}
	}
	if len(args) == 2 && args[1] != "none" {
		if err := timeSpec(d, args[1:]); err != nil {
			return valueErr("%v", err)
		}
	}
	return nil
}

// octalMask follows sshd, which reads the leading octal digits with strtol
// and ignores anything after them.
func octalMask(_ *Distro, args []string) error {
	v, err := one(args)
	if err != nil {
		return err
	}
	digits := len(v) - len(strings.TrimLeft(v, "01234567"))
	if digits == 0 {
		return argErr(0, "expected an octal mode such as 0177, got %q", v)
	}
	n, err := strconv.ParseInt(v[:digits], 8, 32)
	if err != nil || n > 0777 {
		return argErr(0, "expected an octal mode such as 0177, got %q", v)
	}
	if digits < len(v) {
		return &checkError{msg: fmt.Sprintf("sshd reads %q as %04o and ignores the rest", v, n), arg: 0, name: -1, warn: true}
	}
	return nil
}

func subsystem(_ *Distro, args []string) error {
	if len(args) < 2 {
		return valueErr("expected a subsystem name and a command")
	}
	return nil
}
