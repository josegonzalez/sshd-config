package lint

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Distro describes the OpenSSH server a distribution release ships, as far as
// sshd_config is concerned.
//
// The data was taken from each release's patched openssh source package
// (servconf.c, servconf.h, sshd_config.5) and from `ssh -Q` run against the
// installed openssh-server package:
//
//	ubuntu-22.04  1:8.9p1-3ubuntu0.18
//	debian-12     1:9.2p1-2+deb12u10
//	ubuntu-24.04  1:9.6p1-3ubuntu13.20
//	debian-13     1:10.0p1-7+deb13u4
//	ubuntu-26.04  1:10.2p1-2ubuntu3.8
//
// Best-practice lists follow the ssh-audit hardening guides and ssh-audit's
// built-in server policies for each release (see bestpractice.go).
type Distro struct {
	// ID is the value accepted by --distro, e.g. "ubuntu-24.04".
	ID string
	// Name is a human-readable name.
	Name string
	// OpenSSH is the upstream OpenSSH version of the package.
	OpenSSH string
	// version is OpenSSH as major*100+minor, for comparisons.
	version int

	kex           []string
	keySig        []string
	caSig         []string
	matchCriteria []string

	best bestPractice
}

// Version returns the release's OpenSSH version as major*100+minor.
func (d *Distro) Version() int { return d.version }

var (
	ciphers = []string{
		"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
		"aes128-ctr", "aes192-ctr", "aes256-ctr",
		"aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com",
	}
	macs = []string{
		"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
		"hmac-sha2-256", "hmac-sha2-512",
		"umac-64@openssh.com", "umac-128@openssh.com",
		"hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
		"hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
		"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
		"umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
	}
	kexCommon = []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"sntrup761x25519-sha512@openssh.com",
	}
	// gssKex are the GSSAPI key exchange name prefixes added by the Debian
	// GSSAPI patch, accepted by GSSAPIKexAlgorithms.
	gssKex = []string{
		"gss-gex-sha1-", "gss-group1-sha1-", "gss-group14-sha1-",
		"gss-group14-sha256-", "gss-group16-sha512-", "gss-nistp256-sha256-",
		"gss-curve25519-sha256-",
	}
	keySigCommon = []string{
		"ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com",
		"sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
		"ssh-rsa", "ssh-rsa-cert-v01@openssh.com",
		"rsa-sha2-256", "rsa-sha2-256-cert-v01@openssh.com",
		"rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com",
	}
	// DSA was removed in OpenSSH 10.0.
	keySigDSA = []string{"ssh-dss", "ssh-dss-cert-v01@openssh.com"}

	matchCriteriaCommon = []string{"all", "user", "group", "host", "address", "localaddress", "localport", "rdomain"}
)

func concat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// caSigFor derives the CASignatureAlgorithms candidates from the signature
// algorithms: certificate types cannot sign certificates.
func caSigFor(keySig []string) []string {
	var out []string
	for _, s := range keySig {
		if !strings.Contains(s, "-cert-") {
			out = append(out, s)
		}
	}
	return out
}

// Distros lists the supported releases in OpenSSH version order.
var Distros = []*Distro{
	{
		ID: "ubuntu-22.04", Name: "Ubuntu 22.04 LTS", OpenSSH: "8.9p1", version: 809,
		kex:           kexCommon,
		keySig:        concat(keySigCommon, keySigDSA),
		matchCriteria: matchCriteriaCommon,
		best:          bestUbuntu2204,
	},
	{
		ID: "debian-12", Name: "Debian 12 (bookworm)", OpenSSH: "9.2p1", version: 902,
		// Debian backported the sntrup761x25519-sha512 name.
		kex:           concat(kexCommon, []string{"sntrup761x25519-sha512"}),
		keySig:        concat(keySigCommon, keySigDSA),
		matchCriteria: matchCriteriaCommon,
		best:          bestDebian12,
	},
	{
		ID: "ubuntu-24.04", Name: "Ubuntu 24.04 LTS", OpenSSH: "9.6p1", version: 906,
		kex:           kexCommon,
		keySig:        concat(keySigCommon, keySigDSA),
		matchCriteria: matchCriteriaCommon,
		best:          bestUbuntu2404,
	},
	{
		ID: "debian-13", Name: "Debian 13 (trixie)", OpenSSH: "10.0p1", version: 1000,
		kex:           concat(kexCommon, []string{"sntrup761x25519-sha512", "mlkem768x25519-sha256"}),
		keySig:        keySigCommon,
		matchCriteria: concat(matchCriteriaCommon, []string{"invalid-user", "version"}),
		best:          bestDebian13,
	},
	{
		ID: "ubuntu-26.04", Name: "Ubuntu 26.04 LTS", OpenSSH: "10.2p1", version: 1002,
		kex:           concat(kexCommon, []string{"sntrup761x25519-sha512", "mlkem768x25519-sha256"}),
		keySig:        keySigCommon,
		matchCriteria: concat(matchCriteriaCommon, []string{"invalid-user", "version"}),
		best:          bestUbuntu2604,
	},
}

func init() {
	for _, d := range Distros {
		d.caSig = caSigFor(d.keySig)
	}
}

// Any is used when no distro is chosen or detected: a keyword or value is
// accepted when any supported release accepts it, and a best-practice value is
// accepted when any release's guidance recommends it.
var Any = buildAny()

func buildAny() *Distro {
	d := &Distro{ID: "any", Name: "any supported release", OpenSSH: "any", version: 1 << 30}
	union := func(get func(*Distro) []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, x := range Distros {
			for _, v := range get(x) {
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
		return out
	}
	d.kex = union(func(x *Distro) []string { return x.kex })
	d.keySig = union(func(x *Distro) []string { return x.keySig })
	d.caSig = caSigFor(d.keySig)
	d.matchCriteria = union(func(x *Distro) []string { return x.matchCriteria })
	d.best = unionBest()
	return d
}

// DistroIDs returns the accepted --distro values.
func DistroIDs() []string {
	ids := []string{}
	for _, d := range Distros {
		ids = append(ids, d.ID)
	}
	return append(ids, Any.ID)
}

// LookupDistro finds a distro by ID, case-insensitively.
func LookupDistro(id string) (*Distro, error) {
	if strings.EqualFold(id, Any.ID) {
		return Any, nil
	}
	for _, d := range Distros {
		if strings.EqualFold(d.ID, id) {
			return d, nil
		}
	}
	return nil, fmt.Errorf("unknown distro %q, expected one of: %s", id, strings.Join(DistroIDs(), ", "))
}

// DetectDistro reads an os-release file (normally /etc/os-release) and returns
// the matching distro, or Any when the file is missing or the release is not
// one of the supported ones.
func DetectDistro(osRelease string) *Distro {
	f, err := os.Open(osRelease)
	if err != nil {
		return Any
	}
	defer f.Close()

	fields := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		fields[k] = strings.Trim(v, `"'`)
	}
	d, err := LookupDistro(fields["ID"] + "-" + fields["VERSION_ID"])
	if err != nil {
		return Any
	}
	return d
}

func setOf(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, v := range list {
		m[v] = true
	}
	return m
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
