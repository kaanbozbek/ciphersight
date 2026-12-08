using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Signers;
class A {
  void F() {
    var e = ECDsa.Create(ECCurve.NamedCurves.nistP521);
    var d = ECDiffieHellman.Create(ECCurve.NamedCurves.brainpoolP384r1);
    var c = ECDsa.Create(ECCurve.CreateFromFriendlyName("secp256k1"));
    var s = new Ed25519Signer();
    var sm = new SM2Signer();
  }
}
static class P {
  void G() { var s = Bls12381.Sign(sk, msg); }
  void H() { var g = Bn254.G1.Generator; }
}
