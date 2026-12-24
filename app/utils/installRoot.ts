import { commonNameOf } from './caTree'
import { certificateFileName, pemToDer } from './download'

/** The systems a root certificate can be installed on with one command. */
export const INSTALL_SYSTEMS = ['debian', 'redhat', 'macos', 'windows'] as const
export type InstallSystem = (typeof INSTALL_SYSTEMS)[number]

/**
 * The root a CA's certificates lead to: the CA itself, or the last certificate of its chain, which
 * always ends at a self-signed root. That includes roots certifly has no key for.
 */
export function rootCertificateOf<T>(ca: { active_certificate: T | null; chain: T[] }): T | null {
  return ca.chain.at(-1) ?? ca.active_certificate
}

/**
 * The command that makes a device trust a root. It holds the certificate itself: a device that
 * does not trust the root yet could not check whom it downloads it from. The file name ends in the
 * fingerprint, so running it again changes nothing and a new root does not replace the old one.
 */
export function installRootCommand(system: InstallSystem, root: { pem: string; subject: string; fingerprint_sha256: string }): string {
  const body = btoa(String.fromCharCode(...pemToDer(root.pem)))
  if (system === 'windows') {
    const x509 = 'Security.Cryptography.X509Certificates'
    return (
      `& { $ErrorActionPreference = 'Stop'; $c = [${x509}.X509Certificate2]::new([byte[]][Convert]::FromBase64String('${body}')); ` +
      `$s = [${x509}.X509Store]::new('Root', 'LocalMachine'); $s.Open('ReadWrite'); $s.Add($c); $s.Close() }`
    )
  }
  // Only base64 and a cleaned name go into the script, so nothing in a certificate can end its quotes.
  const pem = ['-----BEGIN CERTIFICATE-----', ...(body.match(/.{1,64}/g) ?? []), '-----END CERTIFICATE-----'].join('\n')
  const name = `${certificateFileName(commonNameOf(root.subject)).toLowerCase().slice(0, 64)}-${root.fingerprint_sha256.slice(0, 8).toLowerCase()}`
  const write = (file: string) => `cat > ${file} <<EOF\n${pem}\nEOF`
  const script = {
    debian: [write(`/usr/local/share/ca-certificates/${name}.crt`), 'update-ca-certificates'],
    redhat: [write(`/etc/pki/ca-trust/source/anchors/${name}.pem`), 'update-ca-trust extract'],
    macos: ['f=$(mktemp)', write('"$f"'), 'security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$f"', 'rm "$f"'],
  }[system]
  return `sudo sh -c 'set -e\numask 022\n${script.join('\n')}'`
}
