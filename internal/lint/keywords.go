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
	keywords[strings.ToLower(k.name)] = &k
}

func lookupKeyword(name string) *keyword {
	return keywords[strings.ToLower(name)]
}

func init() {
	for _, k := range []keyword{
		{name: "AcceptEnv", matchSince: all, repeatable: true, check: listOf(acceptEnvName)},
		{name: "AddressFamily", matchSince: global, check: oneOf(true, "any", "inet", "inet6")},
		{name: "AllowAgentForwarding", matchSince: all, check: flag},
		{name: "AllowGroups", matchSince: all, repeatable: true, check: anyArgs},
		{name: "AllowStreamLocalForwarding", matchSince: all, check: forwarding},
		{name: "AllowTcpForwarding", matchSince: all, check: forwarding},
		{name: "AllowUsers", matchSince: all, repeatable: true, check: anyArgs},
		{name: "AuthenticationMethods", matchSince: all, check: authenticationMethods},
		{name: "AuthorizedKeysCommand", matchSince: all, check: anyArgs},
		{name: "AuthorizedKeysCommandUser", matchSince: all, check: single},
		{name: "AuthorizedKeysFile", matchSince: all, check: anyArgs},
		{name: "AuthorizedPrincipalsCommand", matchSince: all, check: anyArgs},
		{name: "AuthorizedPrincipalsCommandUser", matchSince: all, check: single},
		{name: "AuthorizedPrincipalsFile", matchSince: all, check: single},
		{name: "Banner", matchSince: all, check: single},
		{name: "CASignatureAlgorithms", matchSince: all, check: algorithms(func(d *Distro) []string { return d.caSig })},
		{name: "ChannelTimeout", since: 902, matchSince: all, check: anyArgs},
		{name: "ChrootDirectory", matchSince: all, check: single},
		{name: "Ciphers", matchSince: global, check: algorithms(func(*Distro) []string { return ciphers })},
		{name: "ClientAliveCountMax", matchSince: all, check: integer(0)},
		{name: "ClientAliveInterval", matchSince: all, check: timeSpec},
		{name: "Compression", matchSince: global, check: oneOf(true, "yes", "delayed", "no")},
		{name: "DebianBanner", matchSince: global, check: flag},
		{name: "DenyGroups", matchSince: all, repeatable: true, check: anyArgs},
		{name: "DenyUsers", matchSince: all, repeatable: true, check: anyArgs},
		{name: "DisableForwarding", matchSince: all, check: flag},
		{name: "ExposeAuthInfo", matchSince: all, check: flag},
		{name: "FingerprintHash", matchSince: global, check: oneOf(true, "md5", "sha256")},
		{name: "ForceCommand", matchSince: all, check: anyArgs},
		{name: "GatewayPorts", matchSince: all, check: oneOf(true, "clientspecified", "yes", "no")},
		{name: "GSSAPIAuthentication", matchSince: all, check: flag},
		{name: "GSSAPICleanupCredentials", matchSince: global, check: flag},
		{name: "GSSAPIKexAlgorithms", matchSince: global, check: algorithms(func(*Distro) []string { return gssKex })},
		{name: "GSSAPIKeyExchange", matchSince: global, check: flag},
		{name: "GSSAPIStoreCredentialsOnRekey", matchSince: global, check: flag},
		{name: "GSSAPIStrictAcceptorCheck", matchSince: global, check: flag},
		{name: "HostbasedAcceptedAlgorithms", matchSince: all, check: algorithms(func(d *Distro) []string { return d.keySig })},
		{name: "HostbasedAuthentication", matchSince: all, check: flag},
		{name: "HostbasedUsesNameFromPacketOnly", matchSince: all, check: flag},
		{name: "HostCertificate", matchSince: global, repeatable: true, check: single},
		{name: "HostKey", matchSince: global, repeatable: true, check: single},
		{name: "HostKeyAgent", matchSince: global, check: single},
		{name: "HostKeyAlgorithms", matchSince: global, check: algorithms(func(d *Distro) []string { return d.keySig })},
		{name: "IgnoreRhosts", matchSince: all, check: oneOf(true, "yes", "no", "shosts-only")},
		{name: "IgnoreUserKnownHosts", matchSince: global, check: flag},
		{name: "Include", matchSince: all, repeatable: true, check: anyArgs},
		{name: "IPQoS", matchSince: all, check: argCount(1, 2)},
		{name: "KbdInteractiveAuthentication", matchSince: all, check: flag},
		{name: "KerberosAuthentication", matchSince: all, check: flag},
		{name: "KerberosOrLocalPasswd", matchSince: global, check: flag},
		{name: "KerberosTicketCleanup", matchSince: global, check: flag},
		{name: "KexAlgorithms", matchSince: global, check: algorithms(func(d *Distro) []string { return concat(d.kex, gssKex) })},
		{name: "ListenAddress", matchSince: global, repeatable: true, check: listenAddress},
		{name: "LoginGraceTime", matchSince: global, check: timeSpec},
		{name: "LogLevel", matchSince: all, check: oneOf(true, "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3")},
		{name: "LogVerbose", matchSince: all, check: anyArgs},
		{name: "MACs", matchSince: global, check: algorithms(func(*Distro) []string { return macs })},
		{name: "Match", matchSince: all, repeatable: true},
		{name: "MaxAuthTries", matchSince: all, check: integer(0)},
		{name: "MaxSessions", matchSince: all, check: integer(0)},
		{name: "MaxStartups", matchSince: global, check: maxStartups},
		{name: "ModuliFile", matchSince: global, check: single},
		{name: "PAMServiceName", since: 1000, matchSince: all, check: single},
		{name: "PasswordAuthentication", matchSince: all, check: flag},
		{name: "PermitEmptyPasswords", matchSince: all, check: flag},
		{name: "PermitListen", matchSince: all, check: anyArgs},
		{name: "PermitOpen", matchSince: all, check: anyArgs},
		{name: "PermitRootLogin", matchSince: all, check: oneOf(true, "yes", "no", "prohibit-password", "without-password", "forced-commands-only")},
		{name: "PermitTTY", matchSince: all, check: flag},
		{name: "PermitTunnel", matchSince: all, check: oneOf(false, "yes", "no", "point-to-point", "ethernet")},
		{name: "PermitUserEnvironment", matchSince: global, check: single},
		{name: "PermitUserRC", matchSince: all, check: flag},
		{name: "PerSourceMaxStartups", matchSince: global, check: perSourceMaxStartups},
		{name: "PerSourceNetBlockSize", matchSince: global, check: perSourceNetBlockSize},
		{name: "PerSourcePenalties", since: 1000, matchSince: global, check: anyArgs},
		{name: "PerSourcePenaltyExemptList", since: 1000, matchSince: global, check: single},
		{name: "PidFile", matchSince: global, check: single},
		{name: "Port", matchSince: global, repeatable: true, check: port},
		{name: "PrintLastLog", matchSince: global, check: flag},
		{name: "PrintMotd", matchSince: global, check: flag},
		{name: "PubkeyAcceptedAlgorithms", matchSince: all, check: algorithms(func(d *Distro) []string { return d.keySig })},
		{name: "PubkeyAuthentication", matchSince: all, check: flag},
		{name: "PubkeyAuthOptions", matchSince: all, check: pubkeyAuthOptions},
		{name: "RDomain", matchSince: all, check: single},
		{name: "RefuseConnection", since: 1000, matchSince: all, check: flag},
		{name: "RekeyLimit", matchSince: all, check: rekeyLimit},
		{name: "RequiredRSASize", since: 902, matchSince: all, check: integer(0)},
		{name: "RevokedKeys", matchSince: all, check: anyArgs},
		{name: "SecurityKeyProvider", matchSince: global, check: single},
		{name: "SetEnv", matchSince: all, check: listOf(setEnvValue)},
		{name: "SshdAuthPath", since: 1000, matchSince: global, check: single},
		{name: "SshdSessionPath", since: 1000, matchSince: global, check: single},
		{name: "StreamLocalBindMask", matchSince: all, check: octalMask},
		{name: "StreamLocalBindUnlink", matchSince: all, check: flag},
		{name: "StrictModes", matchSince: global, check: flag},
		{name: "Subsystem", matchSince: 906, repeatable: true, check: subsystem},
		{name: "SyslogFacility", matchSince: global, check: oneOf(true, "DAEMON", "USER", "AUTH", "AUTHPRIV", "LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7")},
		{name: "TCPKeepAlive", matchSince: global, check: flag},
		{name: "TrustedUserCAKeys", matchSince: all, check: single},
		{name: "UnusedConnectionTimeout", since: 902, matchSince: all, check: timeOrNone},
		{name: "UseDNS", matchSince: global, check: flag},
		{name: "UsePAM", matchSince: global, check: flag},
		{name: "VersionAddendum", matchSince: global, check: anyArgs},
		{name: "X11DisplayOffset", matchSince: all, check: integer(0)},
		{name: "X11Forwarding", matchSince: all, check: flag},
		{name: "X11UseLocalhost", matchSince: all, check: flag},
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

func argCount(min, max int) checkFunc {
	return func(_ *Distro, args []string) error {
		if len(args) < min || (max > 0 && len(args) > max) {
			if min == max {
				return fmt.Errorf("expected %d argument(s), got %d", min, len(args))
			}
			return fmt.Errorf("expected %d to %d arguments, got %d", min, max, len(args))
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
		return "", fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	return args[0], nil
}

func oneOf(ignoreCase bool, values ...string) checkFunc {
	return func(_ *Distro, args []string) error {
		v, err := one(args)
		if err != nil {
			return err
		}
		for _, want := range values {
			if v == want || (ignoreCase && strings.EqualFold(v, want)) {
				return nil
			}
		}
		return fmt.Errorf("expected one of %s, got %q", strings.Join(values, ", "), v)
	}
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
			return fmt.Errorf("expected an integer, got %q", v)
		}
		if n < min {
			return fmt.Errorf("expected an integer of at least %d, got %d", min, n)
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
		return fmt.Errorf("expected a time such as 30, 30s, 5m or 1h30m, got %q", v)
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
		return fmt.Errorf("expected a port number from 1 to 65535, got %q", v)
	}
	return nil
}

func listOf(each func(string) error) checkFunc {
	return func(_ *Distro, args []string) error {
		for _, a := range args {
			if err := each(a); err != nil {
				return err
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
// use * and ? wildcards.
func algorithms(supported func(*Distro) []string) checkFunc {
	return func(d *Distro, args []string) error {
		v, err := one(args)
		if err != nil {
			return err
		}
		names := supported(d)
		for _, name := range algoNames(v) {
			if name == "" {
				return fmt.Errorf("empty algorithm name in %q", v)
			}
			if !algoKnown(name, names) {
				return fmt.Errorf("%q is not supported on %s", name, d.Name)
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
	for _, a := range args {
		if a == "any" {
			if len(args) > 1 {
				return fmt.Errorf(`"any" must appear alone`)
			}
			continue
		}
		for _, m := range strings.Split(a, ",") {
			method, _, _ := strings.Cut(m, ":")
			if !authMethods[method] {
				return fmt.Errorf("unknown authentication method %q", m)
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
	return fmt.Errorf("expected an address, optionally followed by \"rdomain <domain>\"")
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
			return fmt.Errorf("expected N or start:rate:full, got %q", v)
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
	return fmt.Errorf("expected N or start:rate:full (start <= full, rate 1-100), got %q", v)
}

func perSourceMaxStartups(d *Distro, args []string) error {
	if len(args) == 1 && args[0] == "none" {
		return nil
	}
	if err := integer(1)(d, args); err != nil {
		return fmt.Errorf("expected \"none\" or a positive integer, got %q", strings.Join(args, " "))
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
		return fmt.Errorf("expected IPv4 prefix length (0-32), optionally followed by :IPv6 prefix length (0-128), got %q", v)
	}
	return nil
}

func pubkeyAuthOptions(_ *Distro, args []string) error {
	for _, a := range args {
		switch a {
		case "none", "touch-required", "verify-required":
		default:
			return fmt.Errorf("expected none, touch-required or verify-required, got %q", a)
		}
	}
	return nil
}

// scaledRe matches sshd's scan_scaled sizes such as 1G or 512M.
var scaledRe = regexp.MustCompile(`^[0-9]+[KkMmGgTtPpEe]?$`)

func rekeyLimit(d *Distro, args []string) error {
	if len(args) > 2 {
		return fmt.Errorf("expected a data limit and an optional time limit")
	}
	if args[0] != "default" {
		if !scaledRe.MatchString(args[0]) {
			return fmt.Errorf("expected \"default\" or a size such as 1G, got %q", args[0])
		}
		if n, err := strconv.Atoi(args[0]); err == nil && n != 0 && n < 16 {
			return fmt.Errorf("data limit %q is too small", args[0])
		}
	}
	if len(args) == 2 && args[1] != "none" {
		return timeSpec(d, args[1:])
	}
	return nil
}

// warning is returned by a check for a value sshd accepts but probably does
// not mean what it says.
type warning struct{ msg string }

func (w warning) Error() string { return w.msg }

// octalMask follows sshd, which reads the leading octal digits with strtol
// and ignores anything after them.
func octalMask(_ *Distro, args []string) error {
	v, err := one(args)
	if err != nil {
		return err
	}
	digits := len(v) - len(strings.TrimLeft(v, "01234567"))
	if digits == 0 {
		return fmt.Errorf("expected an octal mode such as 0177, got %q", v)
	}
	n, err := strconv.ParseInt(v[:digits], 8, 32)
	if err != nil || n > 0777 {
		return fmt.Errorf("expected an octal mode such as 0177, got %q", v)
	}
	if digits < len(v) {
		return warning{fmt.Sprintf("sshd reads %q as %04o and ignores the rest", v, n)}
	}
	return nil
}

func subsystem(_ *Distro, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("expected a subsystem name and a command")
	}
	return nil
}
