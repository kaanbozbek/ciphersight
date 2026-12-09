import { useState, type FormEvent } from "react";
import { ApiError, apiSend } from "../api/client";
import type { Finding, HistoryEvent } from "../api/types";
import { useApi } from "../hooks/useApi";
import { algLabel, fmtDate, fmtDay, humanize, shortSha } from "../lib/format";
import { ConfidenceBadge, Drawer, ErrorState, Field, LifecycleBadge, List, Notice, PQCBadge, SeverityBadge, Skeleton } from "./ui";

// ─── Compliance mapping ───────────────────────────────────────────────────

interface ComplianceRef { standard: string; clause: string; note: string; }

const COMPLIANCE_MAP: Record<string, ComplianceRef[]> = {
  MD5: [
    { standard: "NIST SP 800-131A r2", clause: "§3",           note: "Disallowed for all uses since Jan 2014" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "Disallowed as 'weak cryptographic algorithm'" },
    { standard: "FIPS 140-3",          clause: "Annex A",      note: "Not an approved hash algorithm" },
    { standard: "BSI TR-02102-1 2024", clause: "§4.1",         note: "Not recommended — collision resistance broken" },
  ],
  "SHA-1": [
    { standard: "NIST SP 800-131A r2", clause: "§9",           note: "Disallowed for signatures; legacy verification only through 2030" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "Disallowed in new implementations" },
    { standard: "CA/B Forum",          clause: "Baseline §7.1.3", note: "TLS certificates must not use SHA-1 after 2016" },
  ],
  SHA1: [
    { standard: "NIST SP 800-131A r2", clause: "§9",           note: "Disallowed for signatures; legacy verification only through 2030" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "Disallowed in new implementations" },
  ],
  DES: [
    { standard: "NIST SP 800-131A r2", clause: "§2",           note: "Disallowed since Jan 2014 — 56-bit key" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "Explicitly listed as 'weak cryptographic algorithm'" },
    { standard: "FIPS 140-3",          clause: "Annex A",      note: "Not an approved block cipher" },
  ],
  "3DES": [
    { standard: "NIST SP 800-131A r2", clause: "§2",           note: "Disallowed after Dec 2023 — SWEET32 attack" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "Disallowed in new implementations" },
    { standard: "BSI TR-02102-1 2024", clause: "§4.2",         note: "Not recommended — effective key strength ≤ 112 bits" },
  ],
  RC4: [
    { standard: "RFC 7465",            clause: "§2",           note: "Prohibited in TLS since 2015" },
    { standard: "NIST SP 800-52 r2",   clause: "§3.3.1",       note: "RC4 not permitted in government TLS" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "Explicitly disallowed" },
  ],
  RSA: [
    { standard: "NIST SP 800-131A r2", clause: "§3",           note: "RSA < 2048-bit disallowed; 3072-bit recommended beyond 2030" },
    { standard: "BSI TR-02102-1 2024", clause: "§4.4",         note: "Minimum 3000-bit key (IFC)" },
    { standard: "PCI-DSS 4.0",         clause: "§6.2.4",       note: "RSA < 2048-bit considered weak" },
  ],
  DSA: [
    { standard: "FIPS 186-5",          clause: "§3",           note: "DSA no longer approved for signature generation (2023)" },
    { standard: "NIST SP 800-131A r2", clause: "§3",           note: "DSA-1024 disallowed" },
    { standard: "BSI TR-02102-1 2024", clause: "§4.3",         note: "DSA not recommended for new implementations" },
  ],
  DH: [
    { standard: "NIST SP 800-131A r2", clause: "§5",           note: "DH < 2048-bit disallowed since Jan 2014" },
    { standard: "RFC 7919",            clause: "",              note: "Only 2048-bit and larger FFDHE groups are safe" },
    { standard: "BSI TR-02102-1 2024", clause: "§4.5",         note: "Minimum 3000-bit (DL); prefer ECDH" },
  ],
  TLS: [
    { standard: "NIST SP 800-52 r2",   clause: "§3.3",         note: "TLS 1.0/1.1 disallowed; TLS 1.3 recommended" },
    { standard: "PCI-DSS 4.0",         clause: "§4.2.1",       note: "TLS < 1.2 must be disabled" },
    { standard: "RFC 8996",            clause: "",              note: "TLS 1.0 and TLS 1.1 formally deprecated" },
  ],
  SSL: [
    { standard: "NIST SP 800-52 r2",   clause: "§3.3",         note: "SSL 2.0/3.0 disallowed — POODLE, BEAST" },
    { standard: "PCI-DSS 4.0",         clause: "§4.2.1",       note: "SSL explicitly prohibited" },
    { standard: "RFC 7568",            clause: "",              note: "SSL 3.0 formally deprecated" },
  ],
  AES: [
    { standard: "NIST SP 800-38A",     clause: "§6.1",         note: "ECB mode not recommended — no semantic security" },
    { standard: "BSI TR-02102-1 2024", clause: "§4.2",         note: "ECB must not be used for data longer than one block" },
  ],
  NONE: [
    { standard: "OWASP JWT Cheat Sheet", clause: "Rule #1",    note: "Never accept alg:none — disables signature verification entirely" },
    { standard: "RFC 8725",            clause: "§3.1",         note: "JWT 'none' algorithm is explicitly prohibited in production" },
  ],
};

function ComplianceSection({ f }: { f: Finding }) {
  const algKey = f.algorithm?.toUpperCase() ?? "";
  const refs = COMPLIANCE_MAP[algKey] ?? COMPLIANCE_MAP[f.algorithm ?? ""];
  if (!refs?.length) return null;
  return (
    <section className="border-b border-border px-5 py-4">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Compliance Impact</h3>
      <div className="overflow-x-auto -mx-1">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-muted">
              <th className="pb-1 pr-3 font-medium">Standard</th>
              <th className="pb-1 pr-3 font-medium">Clause</th>
              <th className="pb-1 font-medium">Requirement</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {refs.map((r) => (
              <tr key={r.standard + r.clause}>
                <td className="py-1 pr-3 font-medium text-fg whitespace-nowrap">{r.standard}</td>
                <td className="py-1 pr-3 mono text-muted whitespace-nowrap">{r.clause}</td>
                <td className="py-1 text-muted">{r.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// ─── Code Fix Examples ────────────────────────────────────────────────────

interface CodeExample {
  lang: string;
  before: string;
  after: string;
}

const CODE_EXAMPLES: Record<string, CodeExample> = {
  MD5: {
    lang: "python",
    before: `import hashlib\nhash = hashlib.md5(data).hexdigest()`,
    after:  `import hashlib\nhash = hashlib.sha256(data).hexdigest()`,
  },
  "SHA-1": {
    lang: "python",
    before: `import hashlib\nhash = hashlib.sha1(data).hexdigest()`,
    after:  `import hashlib\nhash = hashlib.sha256(data).hexdigest()`,
  },
  DES: {
    lang: "python",
    before: `from Crypto.Cipher import DES\ncipher = DES.new(key, DES.MODE_ECB)`,
    after:  `from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_GCM)\nciphertext, tag = cipher.encrypt_and_digest(plaintext)`,
  },
  "3DES": {
    lang: "java",
    before: `Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");\nc.init(Cipher.ENCRYPT_MODE, key);`,
    after:  `Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\nc.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));`,
  },
  RC4: {
    lang: "python",
    before: `from Crypto.Cipher import ARC4\ncipher = ARC4.new(key)`,
    after:  `from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_GCM)\nciphertext, tag = cipher.encrypt_and_digest(plaintext)`,
  },
  RSA: {
    lang: "python",
    before: `from Crypto.PublicKey import RSA\nkey = RSA.generate(1024)`,
    after:  `# Classical upgrade\nkey = RSA.generate(3072)\n# PQC (post-quantum)\n# from mlkem import KeyPair  # e.g. pymlkem\n# kp = KeyPair.generate(768)`,
  },
  DSA: {
    lang: "java",
    before: `KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");\nkpg.initialize(1024);`,
    after:  `// Classical: use ECDSA P-256\nKeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");\nkpg.initialize(new ECGenParameterSpec("secp256r1"));\n// PQC: use ML-DSA-44 via BouncyCastle 1.76+`,
  },
  DH: {
    lang: "python",
    before: `from cryptography.hazmat.primitives.asymmetric import dh\nparams = dh.generate_parameters(generator=2, key_size=512)`,
    after:  `from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nprivate = X25519PrivateKey.generate()\n# PQC hybrid: combine X25519 with ML-KEM-768`,
  },
  TLS: {
    lang: "nginx",
    before: `ssl_protocols SSLv3 TLSv1 TLSv1.1 TLSv1.2;`,
    after:  `ssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;`,
  },
  AES: {
    lang: "java",
    before: `Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\nc.init(Cipher.ENCRYPT_MODE, key);`,
    after:  `Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\nbyte[] iv = new byte[12]; secureRandom.nextBytes(iv);\nc.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));`,
  },
  NONE: {
    lang: "typescript",
    before: `jwt.sign(payload, "", { algorithm: "none" })`,
    after:  `jwt.sign(payload, process.env.JWT_SECRET, { algorithm: "HS256" })`,
  },
};

// ─── Migration Guide lookup ────────────────────────────────────────────────

interface TrackGuide {
  replace: string;   // replacement algorithm(s)
  why: string;       // one-line reason
}

interface MigrationGuideData {
  classical: TrackGuide | null;  // null = already OK
  pqc: TrackGuide | null;        // null = already quantum-safe
}

function getMigrationGuide(f: Finding): MigrationGuideData | null {
  const alg = f.algorithm?.toUpperCase() ?? "";
  const prim = f.primitive?.toLowerCase() ?? "";
  const bits = f.key_bits ?? 0;
  const param = (f.parameter ?? "").toUpperCase();

  // ── Hashes ──────────────────────────────────────────────────────────────
  if (alg === "MD5" || alg.startsWith("MD5")) {
    return {
      classical: { replace: "SHA-256 or SHA-3-256", why: "MD5 is fully broken; practical collisions exist" },
      pqc: null,
    };
  }
  if (alg === "SHA-1" || alg === "SHA1") {
    return {
      classical: { replace: "SHA-256 or SHA-3-256", why: "SHA-1 is collision-broken (SHAttered attack, 2017)" },
      pqc: null,
    };
  }
  if ((alg === "SHA-256" || alg === "SHA2-256") && prim === "hash") {
    return {
      classical: null,
      pqc: null,
    };
  }

  // ── Symmetric ciphers / modes ────────────────────────────────────────────
  if (alg === "DES") {
    return {
      classical: { replace: "AES-256-GCM", why: "DES is 56-bit; bruteforced in hours" },
      pqc: { replace: "AES-256-GCM", why: "Grover halves key space; AES-256 retains 128-bit quantum security" },
    };
  }
  if (alg === "3DES" || alg === "TRIPLEDES" || alg === "DESEDE") {
    return {
      classical: { replace: "AES-256-GCM", why: "3DES has 112-bit effective security; vulnerable to SWEET32" },
      pqc: { replace: "AES-256-GCM", why: "Grover reduces 3DES to ~56 bits quantum — far below safe threshold" },
    };
  }
  if (alg === "RC4") {
    return {
      classical: { replace: "AES-256-GCM or ChaCha20-Poly1305", why: "RC4 has statistical biases; practical plaintext recovery attacks" },
      pqc: { replace: "AES-256-GCM or ChaCha20-Poly1305", why: "Stream cipher is broken classically; modern AEAD ciphers are quantum-safe at 256-bit" },
    };
  }
  if (alg === "AES" || alg.startsWith("AES")) {
    if (param === "ECB") {
      return {
        classical: { replace: "AES-256-GCM", why: "ECB mode leaks patterns; identical blocks produce identical ciphertext" },
        pqc: { replace: "AES-256-GCM", why: "ECB is a mode issue; AES-256 in GCM is quantum-safe" },
      };
    }
    if (bits > 0 && bits < 256) {
      return {
        classical: null,
        pqc: { replace: "AES-256-GCM", why: `Grover's algorithm halves key space; AES-${bits} gives only ${bits / 2}-bit quantum security` },
      };
    }
    return { classical: null, pqc: null };
  }

  // ── Asymmetric / PKE ─────────────────────────────────────────────────────
  if (alg === "RSA") {
    const classicalOk = bits >= 3072;
    return {
      classical: classicalOk
        ? null
        : { replace: "RSA-3072 or ECDSA P-256 / Ed25519", why: `RSA-${bits || "??"} can be factored; 3072-bit is the NIST minimum through 2030` },
      pqc: {
        replace: prim === "hash" || f.operation?.toLowerCase().includes("sign")
          ? "ML-DSA-44 (FIPS 204)"
          : "ML-KEM-768 (FIPS 203)",
        why: "Shor's algorithm factors RSA in polynomial time on a CRQC",
      },
    };
  }
  if (alg === "DSA") {
    return {
      classical: { replace: "ECDSA P-256 or Ed25519", why: `DSA-${bits || "1024"} is weak; NIST deprecated DSA in 2023` },
      pqc: { replace: "ML-DSA-44 (FIPS 204)", why: "Shor's algorithm solves discrete log; ML-DSA is the NIST PQC signing standard" },
    };
  }
  if (alg === "DH" || alg === "DIFFIEHELLMAN") {
    const classicalOk = bits >= 2048;
    return {
      classical: classicalOk
        ? { replace: "ECDH X25519 (more efficient)", why: "Finite-field DH needs 2048+ bits; X25519 is simpler and faster at equivalent security" }
        : { replace: "ECDH X25519 or DH-2048+", why: `DH-${bits || "512"} can be solved with the number-field sieve` },
      pqc: { replace: "X25519 + ML-KEM-768 hybrid (X-Wing)", why: "Shor solves discrete log; hybrid KEM provides classical + PQC security during migration" },
    };
  }
  if (alg === "ECDSA" || alg === "ECDH") {
    const isWeak = ["SECP192K1", "P-192", "SECP256K1"].includes(alg) || (bits > 0 && bits < 256);
    const action = alg === "ECDH" ? "X25519 + ML-KEM-768 (X-Wing)" : "ML-DSA-44 (FIPS 204)";
    return {
      classical: isWeak
        ? { replace: "ECDSA P-256 / Ed25519", why: "Curves below 256-bit offer insufficient classical security" }
        : null,
      pqc: { replace: action, why: "Shor's algorithm solves ECDLP; switch to NIST PQC standards" },
    };
  }
  if (alg === "ED25519" || alg === "ED448") {
    return {
      classical: null,
      pqc: { replace: "ML-DSA-44 (FIPS 204) or SLH-DSA", why: "Shor's algorithm breaks elliptic-curve discrete log including EdDSA curves" },
    };
  }
  if (alg === "X25519" || alg === "X448") {
    return {
      classical: null,
      pqc: { replace: "X25519 + ML-KEM-768 hybrid (X-Wing / RFC 9180)", why: "Shor breaks ECDH; hybrid KEM preserves security against both classical and quantum attackers" },
    };
  }

  // ── TLS / Protocol versions ───────────────────────────────────────────────
  if (alg.startsWith("TLS") || alg === "SSL") {
    return {
      classical: { replace: "TLS 1.3", why: "TLS ≤1.2 has known weaknesses (BEAST, POODLE, LUCKY13); TLS 1.3 removes broken ciphersuites" },
      pqc: { replace: "TLS 1.3 + ML-KEM-768 key share (IANA group 0x11EC)", why: "Harvest-now-decrypt-later threat; add ML-KEM hybrid group in ClientHello" },
    };
  }

  // ── Password KDFs ─────────────────────────────────────────────────────────
  if (["MD5CRYPT", "SHA1CRYPT", "UNSALTED"].some((x) => alg.includes(x)) || (prim === "kdf" && (alg === "MD5" || alg === "SHA-1"))) {
    return {
      classical: { replace: "Argon2id (winner) or bcrypt", why: "Fast hashes allow billions of guesses per second on a GPU" },
      pqc: { replace: "Argon2id", why: "Memory-hard KDF; Grover's speedup is irrelevant against memory/time cost of Argon2" },
    };
  }

  // ── JWT / JOSE ────────────────────────────────────────────────────────────
  if (alg === "NONE" && prim === "jwt") {
    return {
      classical: { replace: "HS256 / RS256 / ES256", why: "alg:none disables signature verification entirely" },
      pqc: { replace: "ML-DSA-44 based JWT (IETF draft-ounsworth)", why: "Once alg:none is fixed, plan PQC signature algorithm for long-lived tokens" },
    };
  }
  if (alg === "HS256" || alg === "HMAC") {
    return {
      classical: null,
      pqc: null,
    };
  }

  // ── Default: no specific guide ────────────────────────────────────────────
  return null;
}

function CodeExampleBlock({ ex }: { ex: CodeExample }) {
  return (
    <div className="mt-3 border-t border-border pt-3">
      <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Code example ({ex.lang})</p>
      <div className="grid gap-2">
        <div>
          <p className="mb-1 text-xs text-muted">Before</p>
          <pre className="overflow-x-auto rounded bg-red-50 p-2 text-xs dark:bg-red-950/40 mono whitespace-pre">{ex.before}</pre>
        </div>
        <div>
          <p className="mb-1 text-xs text-muted">After</p>
          <pre className="overflow-x-auto rounded bg-green-50 p-2 text-xs dark:bg-green-950/40 mono whitespace-pre">{ex.after}</pre>
        </div>
      </div>
    </div>
  );
}

function MigrationGuideCard({ f }: { f: Finding }) {
  const guide = getMigrationGuide(f);
  if (!guide) return null;
  const bothOk = guide.classical === null && guide.pqc === null;
  if (bothOk) return null;

  const algKey = f.algorithm?.toUpperCase() ?? "";
  const example = CODE_EXAMPLES[algKey] ?? CODE_EXAMPLES[f.algorithm ?? ""];

  return (
    <section className="border-b border-border px-5 py-4">
      <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-muted">Migration Guide</h3>
      <div className="grid gap-3 sm:grid-cols-2">
        {/* Classical track */}
        <div className={`rounded-lg border p-3 ${guide.classical ? "border-amber-300 bg-amber-50 dark:border-amber-700 dark:bg-amber-950/30" : "border-green-300 bg-green-50 dark:border-green-700 dark:bg-green-950/30"}`}>
          <div className="mb-1.5 flex items-center gap-1.5">
            <span aria-hidden="true" className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${guide.classical ? "bg-amber-500 text-white" : "bg-ok text-white"}`}>{guide.classical ? "!" : "✓"}</span>
            <span className="text-xs font-semibold text-fg">Now (Classical)</span>
          </div>
          {guide.classical ? (
            <>
              <p className="text-sm font-medium text-fg">→ {guide.classical.replace}</p>
              <p className="mt-1 text-xs text-muted">{guide.classical.why}</p>
            </>
          ) : (
            <p className="text-sm text-green-700 dark:text-green-400">Classically acceptable today</p>
          )}
        </div>

        {/* PQC track */}
        <div className={`rounded-lg border p-3 ${guide.pqc ? "border-purple-300 bg-purple-50 dark:border-purple-700 dark:bg-purple-950/30" : "border-green-300 bg-green-50 dark:border-green-700 dark:bg-green-950/30"}`}>
          <div className="mb-1.5 flex items-center gap-1.5">
            <span aria-hidden="true" className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${guide.pqc ? "bg-sev-unknown text-white" : "bg-ok text-white"}`}>{guide.pqc ? "Q" : "✓"}</span>
            <span className="text-xs font-semibold text-fg">Post-Quantum (CRQC era)</span>
          </div>
          {guide.pqc ? (
            <>
              <p className="text-sm font-medium text-fg">→ {guide.pqc.replace}</p>
              <p className="mt-1 text-xs text-muted">{guide.pqc.why}</p>
            </>
          ) : (
            <p className="text-sm text-green-700 dark:text-green-400">Quantum-safe — no migration needed</p>
          )}
        </div>
      </div>
      {example && <CodeExampleBlock ex={example} />}
    </section>
  );
}

// ──────────────────────────────────────────────────────────────────────────

interface Detail {
  finding: Finding;
  history: HistoryEvent[];
  repository: string;
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-b border-border px-5 py-4">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">{title}</h3>
      {children}
    </section>
  );
}

function ExceptionForm({ f, onDone }: { f: Finding; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState(() => {
    const d = new Date();
    d.setMonth(d.getMonth() + 3);
    return d.toISOString().slice(0, 10);
  });
  const [match, setMatch] = useState<"fingerprint" | "rule_path">("fingerprint");
  const [errs, setErrs] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string>();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErrs({});
    setMsg(undefined);
    try {
      await apiSend("POST", `/api/v1/findings/${f.id}/exceptions`, { reason, expires_at: expires, match });
      onDone();
    } catch (x) {
      if (x instanceof ApiError && x.details?.fields) setErrs(x.details.fields as Record<string, string>);
      else setMsg(x instanceof Error ? x.message : String(x));
    }
  };
  return (
    <form onSubmit={submit} noValidate aria-label="Create policy exception">
      <Field label="Reason (audited)" htmlFor="ex-reason" error={errs.reason} hint="Explain the accepted risk and the plan; 10–1000 characters.">
        <textarea id="ex-reason" className="input" rows={3} value={reason} onChange={(e) => setReason(e.target.value)} aria-invalid={!!errs.reason} aria-describedby={errs.reason ? "ex-reason-error" : "ex-reason-hint"} />
      </Field>
      <div className="grid gap-x-3 sm:grid-cols-2">
        <Field label="Expires on" htmlFor="ex-exp" error={errs.expires_at}>
          <input id="ex-exp" type="date" className="input" value={expires} onChange={(e) => setExpires(e.target.value)} aria-invalid={!!errs.expires_at} />
        </Field>
        <Field label="Applies to" htmlFor="ex-match">
          <select id="ex-match" className="input" value={match} onChange={(e) => setMatch(e.target.value as "fingerprint" | "rule_path")}>
            <option value="fingerprint">This finding (fingerprint)</option>
            <option value="rule_path">This rule in this file</option>
          </select>
        </Field>
      </div>
      {msg && <div role="alert" className="mb-2 text-sm text-sev-high">{msg}</div>}
      <button type="submit" className="btn btn-primary">
        Create exception
      </button>
    </form>
  );
}

export function FindingDrawer({ id, onClose, onChanged }: { id: string | null; onClose: () => void; onChanged?: () => void }) {
  const { data, error, loading, reload } = useApi<Detail>(id ? `/api/v1/findings/${id}` : null);
  const [showEx, setShowEx] = useState(false);
  const f = data?.finding;
  return (
    <Drawer
      open={!!id}
      onOpenChange={(o) => {
        if (!o) {
          setShowEx(false);
          onClose();
        }
      }}
      title={f ? <span className="flex flex-wrap items-center gap-2">{algLabel(f)} <span className="text-sm font-normal text-muted">{f.rule_title}</span></span> : "Finding"}
    >
      {error ? (
        <div className="p-5">
          <ErrorState error={error} onRetry={reload} />
        </div>
      ) : loading || !f || !data ? (
        <Skeleton rows={6} />
      ) : (
        <div>
          <div className="flex flex-wrap items-center gap-2 border-b border-border px-5 py-3">
            <SeverityBadge s={f.severity} />
            <PQCBadge s={f.pqc_status} />
            <ConfidenceBadge c={f.confidence} />
            <LifecycleBadge l={f.lifecycle_status} />
            <span className="text-xs text-muted">
              {f.scope} · usage: {f.usage} · {humanize(f.operation)}
            </span>
          </div>
          <MigrationGuideCard f={f} />
          <ComplianceSection f={f} />
          <Section title="Location">
            <dl className="grid grid-cols-[8rem_1fr] gap-y-1 text-sm">
              <dt className="text-muted">Repository</dt>
              <dd>{data.repository}</dd>
              <dt className="text-muted">File</dt>
              <dd className="mono break-all">
                {f.location.path}:{f.location.line}
                {f.renamed_from && <span className="ml-2 text-xs text-muted">(renamed from {f.renamed_from})</span>}
              </dd>
              <dt className="text-muted">Commit</dt>
              <dd className="mono">{shortSha(f.location.commit)}</dd>
              <dt className="text-muted">Rule</dt>
              <dd className="mono">{f.rule_id}</dd>
              <dt className="text-muted">Detection</dt>
              <dd>{f.detection_method}</dd>
              <dt className="text-muted">Parameters</dt>
              <dd>
                {f.key_bits_known ? `${f.key_bits} bits` : "key size unknown/not applicable"}
                {f.parameter ? ` · ${f.parameter}` : ""}
              </dd>
              <dt className="text-muted">{f.first_seen_kind === "introduced" ? "Introduced" : "First observed"}</dt>
              <dd>
                {fmtDate(f.first_seen)} <span className="mono text-muted">{shortSha(f.first_seen_commit)}</span>
              </dd>
              <dt className="text-muted">Last seen</dt>
              <dd>{fmtDate(f.last_seen)}</dd>
              <dt className="text-muted">Fingerprint</dt>
              <dd className="mono break-all text-xs">{f.fingerprint}</dd>
            </dl>
          </Section>
          <Section title="Evidence (redacted)">
            <pre className="mono overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-surface-2 p-3">{f.evidence_redacted}</pre>
            <p className="mt-1 text-xs text-muted">Secrets, key material and long encoded values are masked before storage and on every export.</p>
          </Section>
          <Section title="Why this assessment">
            <List items={f.rationale} />
            <p className="mt-2 text-xs text-muted">Classical severity and PQC status are independent: a PQC-vulnerable algorithm can be classically acceptable today.</p>
          </Section>
          {f.policy_violations.length > 0 && (
            <Section title="Policy violations">
              <ul className="space-y-1 text-sm">
                {f.policy_violations.map((v, i) => (
                  <li key={i}>
                    <span className="mono text-xs">{v.policy_id}/{v.constraint}</span> — {v.message}
                  </li>
                ))}
              </ul>
            </Section>
          )}
          {f.recommendation && (
            <Section title={`Recommendation (${f.recommendation.track} track)`}>
              <p className="mb-2 text-sm font-medium">{f.recommendation.summary}</p>
              {f.recommendation.rationale && <p className="mb-2 text-sm text-muted">{f.recommendation.rationale}</p>}
              {f.recommendation.approach && f.recommendation.approach.length > 0 && (
                <>
                  <h4 className="mt-2 text-xs font-semibold">Approach</h4>
                  <List items={f.recommendation.approach} />
                </>
              )}
              {f.recommendation.prerequisites && f.recommendation.prerequisites.length > 0 && (
                <>
                  <h4 className="mt-2 text-xs font-semibold">Prerequisites</h4>
                  <List items={f.recommendation.prerequisites} />
                </>
              )}
              {f.recommendation.tests && f.recommendation.tests.length > 0 && (
                <>
                  <h4 className="mt-2 text-xs font-semibold">Validation tests</h4>
                  <List items={f.recommendation.tests} />
                </>
              )}
              {f.recommendation.caveats && f.recommendation.caveats.length > 0 && (
                <>
                  <h4 className="mt-2 text-xs font-semibold">Caveats</h4>
                  <List items={f.recommendation.caveats} />
                </>
              )}
              <p className="mt-2 text-xs text-muted">Impact: {f.recommendation.impact}</p>
            </Section>
          )}
          <Section title="History">
            {data.history.length === 0 ? (
              <p className="text-sm text-muted">No history events recorded. Run a history scan to see when this was introduced (within the scanned window).</p>
            ) : (
              <ol className="space-y-1.5 text-sm">
                {data.history.map((h) => (
                  <li key={h.id} className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-surface-2 px-1.5 text-xs font-medium">{h.type}</span>
                    <span className="mono text-xs">{shortSha(h.commit)}</span>
                    <span className="text-xs text-muted">{fmtDay(h.commit_time)}</span>
                    <span className="truncate text-xs">{h.subject}</span>
                  </li>
                ))}
              </ol>
            )}
          </Section>
          <Section title="References">
            <ul className="space-y-1 text-sm">
              {f.references.map((r) => (
                <li key={r.url}>
                  <a className="text-accent underline-offset-2 hover:underline" href={r.url} target="_blank" rel="noopener noreferrer">
                    {r.title}
                  </a>{" "}
                  {r.status && <span className="text-xs text-muted">({r.status})</span>}
                </li>
              ))}
            </ul>
          </Section>
          <Section title="Policy exception">
            {f.suppressed ? (
              <Notice>{f.suppressed_reason}</Notice>
            ) : showEx ? (
              <ExceptionForm
                f={f}
                onDone={() => {
                  setShowEx(false);
                  reload();
                  onChanged?.();
                }}
              />
            ) : (
              <button className="btn" onClick={() => setShowEx(true)}>
                Create exception…
              </button>
            )}
            <p className="mt-2 text-xs text-muted">Exceptions require a reason and an expiry date and are recorded in the audit log. Revoke them on the Policies page.</p>
          </Section>
        </div>
      )}
    </Drawer>
  );
}
