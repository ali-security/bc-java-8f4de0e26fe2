package org.bouncycastle.tls.test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.PrivateKey;
import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.encodings.PKCS1Encoding;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.TlsContext;
import org.bouncycastle.tls.TlsCredentialedDecryptor;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedDecryptor;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.bouncycastle.tls.crypto.impl.jcajce.JceDefaultTlsCredentialedDecryptor;
import org.bouncycastle.util.Arrays;

import junit.framework.TestCase;

/**
 * CVE-2024-30171 (Marvin attack): RSA key exchange decryption of the EncryptedPreMasterSecret must
 * never reveal a padding or version error to the peer - a random premaster secret is used instead.
 */
public class TlsRsaKeyExchangeTest
    extends TestCase
{
    private static final String CERT_RESOURCE = "x509-server-rsa-enc.pem";
    private static final String KEY_RESOURCE = "x509-server-key-rsa-enc.pem";
    private static final int PRE_MASTER_SECRET_LENGTH = 48;

    private final SecureRandom random = new SecureRandom();

    public void testBcDefaultTlsCredentialedDecryptor()
        throws Exception
    {
        BcTlsCrypto crypto = new BcTlsCrypto(random);
        RSAPrivateCrtKeyParameters privateKey = (RSAPrivateCrtKeyParameters)TlsTestUtils.loadBcPrivateKeyResource(
            KEY_RESOURCE);

        TlsCredentialedDecryptor decryptor = new BcDefaultTlsCredentialedDecryptor(crypto,
            loadCertificate(crypto), privateKey);

        checkDecryptor(decryptor, privateKey);
    }

    public void testJceDefaultTlsCredentialedDecryptor()
        throws Exception
    {
        JcaTlsCrypto crypto = new JcaTlsCryptoProvider().setProvider(new BouncyCastleProvider()).create(random);
        PrivateKey privateKey = TlsTestUtils.loadJcaPrivateKeyResource(crypto, KEY_RESOURCE);

        TlsCredentialedDecryptor decryptor = new JceDefaultTlsCredentialedDecryptor(crypto,
            loadCertificate(crypto), privateKey);

        checkDecryptor(decryptor, (RSAPrivateCrtKeyParameters)TlsTestUtils.loadBcPrivateKeyResource(KEY_RESOURCE));
    }

    private void checkDecryptor(TlsCredentialedDecryptor decryptor, RSAPrivateCrtKeyParameters privateKey)
        throws Exception
    {
        RSAKeyParameters publicKey = new RSAKeyParameters(false, privateKey.getModulus(),
            privateKey.getPublicExponent());
        ProtocolVersion version = ProtocolVersion.TLSv12;

        byte[] pms = new byte[PRE_MASTER_SECRET_LENGTH];
        random.nextBytes(pms);
        pms[0] = (byte)version.getMajorVersion();
        pms[1] = (byte)version.getMinorVersion();

        PKCS1Encoding encoding = new PKCS1Encoding(new RSAEngine());
        encoding.init(true, new ParametersWithRandom(publicKey, random));
        byte[] encPms = encoding.processBlock(pms, 0, pms.length);

        // a valid EncryptedPreMasterSecret with the expected version is decrypted
        byte[] result = decrypt(decryptor, version, encPms);
        assertTrue("premaster secret decryption failed", Arrays.areEqual(pms, result));

        // version mismatch: a random premaster secret is used
        result = decrypt(decryptor, ProtocolVersion.TLSv11, encPms);
        assertEquals(PRE_MASTER_SECRET_LENGTH, result.length);
        assertFalse("premaster secret version mismatch not rejected", Arrays.areEqual(pms, result));

        // bad padding (block type 1): no exception, a fresh random premaster secret every time
        AsymmetricBlockCipher rsa = new RSAEngine();
        rsa.init(true, publicKey);

        int blockSize = rsa.getInputBlockSize();
        byte[] block = new byte[blockSize];
        block[0] = 0x01;
        for (int i = 1; i < blockSize - PRE_MASTER_SECRET_LENGTH - 1; i++)
        {
            block[i] = (byte)0xFF;
        }
        System.arraycopy(pms, 0, block, blockSize - PRE_MASTER_SECRET_LENGTH, PRE_MASTER_SECRET_LENGTH);
        byte[] badPadding = rsa.processBlock(block, 0, block.length);

        byte[] result1 = decrypt(decryptor, version, badPadding);
        byte[] result2 = decrypt(decryptor, version, badPadding);
        assertEquals(PRE_MASTER_SECRET_LENGTH, result1.length);
        assertEquals(PRE_MASTER_SECRET_LENGTH, result2.length);
        assertFalse("premaster secret bad padding not rejected", Arrays.areEqual(pms, result1));
        assertFalse("premaster secret bad padding not rejected", Arrays.areEqual(pms, result2));
        assertFalse("premaster secret fallback not random", Arrays.areEqual(result1, result2));

        // wrong plaintext length (47 bytes): no exception, rejected
        byte[] encShort = encoding.processBlock(pms, 0, PRE_MASTER_SECRET_LENGTH - 1);
        result = decrypt(decryptor, version, encShort);
        assertEquals(PRE_MASTER_SECRET_LENGTH, result.length);
        assertFalse("premaster secret wrong length not rejected", Arrays.areEqual(pms, result));
    }

    private static byte[] decrypt(TlsCredentialedDecryptor decryptor, ProtocolVersion version, byte[] encPms)
        throws Exception
    {
        return decryptor.decrypt(new TlsCryptoParameters(createContext(version)), encPms).extract();
    }

    private static Certificate loadCertificate(TlsCrypto crypto)
        throws Exception
    {
        return TlsTestUtils.loadCertificateChain(ProtocolVersion.TLSv12, crypto, new String[]{ CERT_RESOURCE });
    }

    private static TlsContext createContext(final ProtocolVersion rsaPreMasterSecretVersion)
    {
        return (TlsContext)Proxy.newProxyInstance(TlsContext.class.getClassLoader(), new Class[]{ TlsContext.class },
            new InvocationHandler()
            {
                public Object invoke(Object proxy, Method method, Object[] args)
                {
                    if ("getRSAPreMasterSecretVersion".equals(method.getName()))
                    {
                        return rsaPreMasterSecretVersion;
                    }
                    throw new UnsupportedOperationException(method.getName());
                }
            });
    }
}
