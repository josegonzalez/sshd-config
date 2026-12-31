package lint

// bestPractice holds the hardening recommendations for one release. A nil
// list means there is no recommendation for that keyword on the release.
//
// Algorithm lists come from the ssh-audit project (https://www.ssh-audit.com):
//
//	ubuntu-22.04  "Ubuntu 22.04 LTS Server" guide, policy "Hardened OpenSSH Server v8.9 (version 3)"
//	debian-12     "Debian Bookworm (Debian 12)" guide, policy "Hardened Debian 12 (version 3)"
//	ubuntu-24.04  "Ubuntu 24.04 LTS Server" guide, policy "Hardened OpenSSH Server v9.6 (version 1)"
//	debian-13     policy "Hardened Debian 13 (version 1)"
//	ubuntu-26.04  policy "Hardened OpenSSH Server v10.2 (version 1)"
//
// The policies' ext-info-s and kex-strict-s-v00@openssh.com entries are
// protocol markers rather than KexAlgorithms values and are left out. There
// are no ssh-audit guides for Debian 13 and Ubuntu 26.04, so their
// CASignatureAlgorithms and RequiredRSASize recommendations are carried
// forward from the newest guides.
type bestPractice struct {
	kex         []string
	ciphers     []string
	macs        []string
	hostKeyAlgs []string // HostKeyAlgorithms, PubkeyAcceptedAlgorithms, HostbasedAcceptedAlgorithms
	caSig       []string
	gssKex      []string
	// requiredRSASize is the minimum RequiredRSASize; 0 means no rule.
	requiredRSASize int
}

// exactRules are best practices that apply on every release: when the keyword
// is set, its effective value must be the one given.
var exactRules = []struct{ keyword, want string }{
	{"AuthenticationMethods", "publickey"},
	{"HostbasedAuthentication", "no"},
	{"IgnoreRhosts", "yes"},
	{"KbdInteractiveAuthentication", "no"},
	{"PasswordAuthentication", "no"},
	{"PermitEmptyPasswords", "no"},
	{"PermitRootLogin", "no"},
	{"PubkeyAuthentication", "yes"},
	{"StrictModes", "yes"},
}

// recommendedHostKeys are the HostKey files the ssh-audit guides enable.
var recommendedHostKeys = []string{"/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key"}

var (
	bestCiphers = []string{
		"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes256-ctr",
		"aes192-ctr", "aes128-gcm@openssh.com", "aes128-ctr",
	}
	bestMACs = []string{
		"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com",
	}
	bestHostKeyAlgs = []string{
		"sk-ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
		"rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
		"sk-ssh-ed25519@openssh.com", "ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256",
	}
	bestCASig  = []string{"sk-ssh-ed25519@openssh.com", "ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"}
	bestGSSKex = []string{"gss-curve25519-sha256-", "gss-group16-sha512-"}

	bestKexClassic = []string{
		"sntrup761x25519-sha512@openssh.com", "gss-curve25519-sha256-",
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256",
		"gss-group16-sha512-", "diffie-hellman-group16-sha512",
	}
	bestKexPostQuantum = []string{
		"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	}
)

var (
	bestUbuntu2204 = bestPractice{
		kex: bestKexClassic, ciphers: bestCiphers, macs: bestMACs,
		hostKeyAlgs: bestHostKeyAlgs, caSig: bestCASig, gssKex: bestGSSKex,
	}
	bestDebian12 = bestPractice{
		kex:     concat([]string{"sntrup761x25519-sha512"}, bestKexClassic),
		ciphers: bestCiphers, macs: bestMACs,
		hostKeyAlgs: bestHostKeyAlgs, caSig: bestCASig, gssKex: bestGSSKex,
		requiredRSASize: 3072,
	}
	bestUbuntu2404 = bestPractice{
		kex: bestKexClassic, ciphers: bestCiphers, macs: bestMACs,
		hostKeyAlgs: bestHostKeyAlgs, caSig: bestCASig, gssKex: bestGSSKex,
		requiredRSASize: 3072,
	}
	bestDebian13 = bestPractice{
		kex: bestKexPostQuantum, ciphers: bestCiphers, macs: bestMACs,
		hostKeyAlgs: bestHostKeyAlgs, caSig: bestCASig,
		requiredRSASize: 3072,
	}
	bestUbuntu2604 = bestDebian13
)

// unionBest accepts any value some release recommends.
func unionBest() bestPractice {
	union := func(get func(bestPractice) []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, d := range Distros {
			for _, v := range get(d.best) {
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
		return out
	}
	return bestPractice{
		kex:             union(func(b bestPractice) []string { return b.kex }),
		ciphers:         union(func(b bestPractice) []string { return b.ciphers }),
		macs:            union(func(b bestPractice) []string { return b.macs }),
		hostKeyAlgs:     union(func(b bestPractice) []string { return b.hostKeyAlgs }),
		caSig:           union(func(b bestPractice) []string { return b.caSig }),
		gssKex:          union(func(b bestPractice) []string { return b.gssKex }),
		requiredRSASize: 3072,
	}
}

// algoList returns the recommended list for an algorithm keyword.
func (b bestPractice) algoList(keyword string) []string {
	switch keyword {
	case "KexAlgorithms":
		return b.kex
	case "Ciphers":
		return b.ciphers
	case "MACs":
		return b.macs
	case "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "HostbasedAcceptedAlgorithms":
		return b.hostKeyAlgs
	case "CASignatureAlgorithms":
		return b.caSig
	case "GSSAPIKexAlgorithms":
		return b.gssKex
	}
	return nil
}
