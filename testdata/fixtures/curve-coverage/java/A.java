import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.crypto.signers.ECGOST3410Signer;
import org.bouncycastle.crypto.agreement.ECMQVBasicAgreement;
import org.bouncycastle.crypto.engines.IESEngine;
class A {
  void a() throws Exception {
    Signature s1 = Signature.getInstance("SHA256withECDSA");
    Cipher c1 = Cipher.getInstance("ECIES");
    KeyAgreement k1 = KeyAgreement.getInstance("ECMQV");
    Signature s2 = Signature.getInstance("Ed25519");
    Signature s3 = Signature.getInstance("Ed448");
    KeyAgreement k2 = KeyAgreement.getInstance("X25519");
    KeyAgreement k3 = KeyAgreement.getInstance("X448");
    kpg.initialize(new ECGenParameterSpec("secp192r1"));
    kpg.initialize(new ECGenParameterSpec("secp224r1"));
    kpg.initialize(new ECGenParameterSpec("secp521r1"));
    kpg.initialize(new ECGenParameterSpec("secp256k1"));
    var b = ECNamedCurveTable.getParameterSpec("brainpoolP512r1");
    SM2Signer sm = new SM2Signer();
    ECGOST3410Signer g = new ECGOST3410Signer();
    var m = new ECMQVBasicAgreement();
    var ies = new IESEngine(a, b, c);
  }
}
import supranational.blst.P1;
import org.hyperledger.besu.crypto.altbn128.AltBn128Point;
