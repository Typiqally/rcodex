package org.rcodex;

import java.io.ByteArrayOutputStream;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.UUID;

/** AndroidKeyStore bridge, invoked by the Termux process through app_process. */
public final class DeviceKey {
    private static void validateAlias(String alias) {
        String prefix = "rcodex_android_";
        if (!alias.startsWith(prefix)) throw new IllegalArgumentException("invalid key ID");
        String id = alias.substring(prefix.length());
        if (!UUID.fromString(id).toString().equals(id)) throw new IllegalArgumentException("invalid key ID");
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2) throw new IllegalArgumentException("expected operation and key ID");
        String operation = args[0];
        String alias = args[1];
        validateAlias(alias);
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (operation.equals("create")) {
            if (store.containsAlias(alias)) throw new IllegalStateException("key already exists");
            // Reflection keeps this helper buildable with a standard Java compiler.
            Class<?> builderClass = Class.forName("android.security.keystore.KeyGenParameterSpec$Builder");
            Object builder = builderClass.getConstructor(String.class, int.class).newInstance(alias, 4);
            builderClass.getMethod("setAlgorithmParameterSpec", AlgorithmParameterSpec.class)
                .invoke(builder, new ECGenParameterSpec("secp256r1"));
            builderClass.getMethod("setDigests", String[].class).invoke(builder, (Object) new String[]{"SHA-256"});
            AlgorithmParameterSpec spec = (AlgorithmParameterSpec) builderClass.getMethod("build").invoke(builder);
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            generator.initialize(spec);
            System.out.print(Base64.getEncoder().encodeToString(generator.generateKeyPair().getPublic().getEncoded()));
        } else if (operation.equals("sign")) {
            PrivateKey key = (PrivateKey) store.getKey(alias, null);
            if (key == null) throw new IllegalStateException("device key not found");
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(key);
            ByteArrayOutputStream payload = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int count;
            while ((count = System.in.read(buffer)) != -1) payload.write(buffer, 0, count);
            signature.update(payload.toByteArray());
            System.out.print(Base64.getEncoder().encodeToString(signature.sign()));
        } else if (operation.equals("delete")) {
            store.deleteEntry(alias);
        } else {
            throw new IllegalArgumentException("invalid operation");
        }
    }
}
