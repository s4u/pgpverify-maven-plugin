/*
 * Copyright 2020-2021 Slawomir Jaranowski
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.simplify4u.plugins.pgp;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Comparator;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import io.vavr.CheckedPredicate;
import io.vavr.control.Try;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPSignatureSubpacketVector;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;
import org.simplify4u.plugins.utils.HexUtils;

/**
 * Utility for PGPPublicKey
 */
@Slf4j
public final class PublicKeyUtils {

    private PublicKeyUtils() {
        // No need to instantiate utility class.
    }

    /**
     * Generate string version of key fingerprint
     *
     * @param publicKey given key
     * @return fingerprint as string
     */
    static String fingerprint(PGPPublicKey publicKey) {
        return HexUtils.fingerprintToString(publicKey.getFingerprint());
    }

    /**
     * Generate string version of master key fingerprint
     *
     * @param keyInfo given key
     * @return master key fingerprint as string
     */
    public static String fingerprintForMaster(KeyInfo keyInfo) {
        return Optional.ofNullable(keyInfo.getMaster()).orElse(keyInfo.getFingerprint()).toString();
    }

    /**
     * Generate string with key id description.
     *
     * @param keyInfo a key
     * @return string with key id description
     */
    public static String keyIdDescription(KeyInfo keyInfo) {

        if (keyInfo.getMaster() != null) {
            return String.format("SubKeyId: %s of %s", keyInfo.getFingerprint(), keyInfo.getMaster());
        } else {
            return "KeyId: " + keyInfo.getFingerprint();
        }
    }

    /**
     * Return master key for given sub public key.
     *
     * @param publicKey given key
     * @param publicKeyRing keys ring with master and sub keys
     * @return master key of empty if not found or given key is master key
     */
    static Optional<PGPPublicKey> getMasterKey(PGPPublicKey publicKey, PGPPublicKeyRing publicKeyRing) {

        if (publicKey.isMasterKey()) {
            return Optional.empty();
        }

        Iterator<?> signatures = publicKey.getSignaturesOfType(PGPSignature.SUBKEY_BINDING);
        if (signatures.hasNext()) {
            PGPSignature sig = (PGPSignature) signatures.next();
            return Optional.ofNullable(publicKeyRing.getPublicKey(sig.getKeyID()));
        }

        return Optional.empty();
    }

    static Collection<String> getUserIDs(PGPPublicKey publicKey, PGPPublicKeyRing publicKeyRing) {
        // use getRawUserIDs and standard java String to transform byte array to utf8
        // because BC generate exception if there is some problem in decoding utf8
        // https://github.com/s4u/pgpverify-maven-plugin/issues/61
        Set<byte[]> ret = new LinkedHashSet<>();
        publicKey.getRawUserIDs().forEachRemaining(ret::add);

        getMasterKey(publicKey, publicKeyRing).ifPresent(masterKey ->
                masterKey.getRawUserIDs().forEachRemaining(ret::add)
        );

        return ret.stream()
                .map(b -> new String(b, StandardCharsets.UTF_8))
                .collect(Collectors.toSet());
    }

    /**
     * Calculate expiration date of given key.
     * <p>
     * Key expiration time is taken from the newest verified self-signature - for the primary key from user ID
     * certifications and direct key signatures, for a subkey from subkey binding signatures.
     * A subkey expires also when the primary key expires.
     *
     * @param publicKey     given key
     * @param publicKeyRing keys ring with master and sub keys
     * @return expiration date or empty if key does not expire
     */
    static Optional<Date> getKeyExpirationDate(PGPPublicKey publicKey, PGPPublicKeyRing publicKeyRing) {

        PGPPublicKey primaryKey = publicKeyRing.getPublicKey();

        Optional<Date> expirationDate = newestVerifiedSelfSignature(publicKey, primaryKey)
                .flatMap(sig -> keyExpirationDate(publicKey, sig));

        if (publicKey.isMasterKey()) {
            return expirationDate;
        }

        Optional<Date> primaryExpirationDate = getKeyExpirationDate(primaryKey, publicKeyRing);

        return Stream.of(expirationDate, primaryExpirationDate)
                .filter(Optional::isPresent)
                .map(Optional::get)
                .min(Comparator.naturalOrder());
    }

    private static Optional<Date> keyExpirationDate(PGPPublicKey publicKey, PGPSignature selfSignature) {
        return Optional.ofNullable(selfSignature.getHashedSubPackets())
                .map(PGPSignatureSubpacketVector::getKeyExpirationTime)
                .filter(seconds -> seconds > 0)
                .map(seconds -> new Date(publicKey.getCreationTime().getTime() + seconds * 1000L));
    }

    private static Optional<PGPSignature> newestVerifiedSelfSignature(PGPPublicKey publicKey,
            PGPPublicKey primaryKey) {

        Stream<PGPSignature> verifiedSignatures;

        if (publicKey.isMasterKey()) {
            Stream<PGPSignature> userIdSignatures = stream(publicKey.getRawUserIDs())
                    .flatMap(rawUserId -> stream(publicKey.getSignaturesForID(rawUserId))
                            .filter(sig -> sig.isCertification()
                                    && verifySignature(sig, s -> s.verifyCertification(rawUserId, primaryKey),
                                    primaryKey)));

            Stream<PGPSignature> directKeySignatures = stream(publicKey.getSignaturesOfType(PGPSignature.DIRECT_KEY))
                    .filter(sig -> verifySignature(sig, s -> s.verifyCertification(primaryKey), primaryKey));

            verifiedSignatures = Stream.concat(userIdSignatures, directKeySignatures);
        } else {
            verifiedSignatures = stream(publicKey.getSignaturesOfType(PGPSignature.SUBKEY_BINDING))
                    .filter(sig -> verifySignature(sig, s -> s.verifyCertification(primaryKey, publicKey),
                            primaryKey));
        }

        return verifiedSignatures.max(Comparator.comparing(PGPSignature::getCreationTime));
    }

    private static boolean verifySignature(PGPSignature signature,
            CheckedPredicate<PGPSignature> verifier, PGPPublicKey primaryKey) {
        return Try.of(() -> {
            signature.init(new BcPGPContentVerifierBuilderProvider(), primaryKey);
            return verifier.test(signature);
        }).onFailure(e -> LOGGER.debug("Signature verification failed for key: {} - {}",
                fingerprint(primaryKey), e.getMessage())).getOrElse(false);
    }

    private static <T> Stream<T> stream(Iterator<T> iterator) {
        Iterable<T> iterable = () -> iterator;
        return StreamSupport.stream(iterable.spliterator(), false);
    }

    /**
     * Load Public Keys ring from stream for given keyId.
     *
     * @param keyStream input stream with public keys
     * @param keyId key ID for find proper key ring
     * @return key ring with given key id
     * @throws IOException if problem with comunication
     * @throws PGPException if problem with PGP data
     */
    public static PublicKeyRingPack loadPublicKeyRing(InputStream keyStream, KeyId keyId)
            throws IOException, PGPException {

        InputStream keyIn = PGPUtil.getDecoderStream(keyStream);
        PGPObjectFactory pgpFact = new PGPObjectFactory(keyIn, new BcKeyFingerprintCalculator());

        Optional<PGPPublicKeyRing> publicKeyRing = Optional.empty();
        Optional<PGPSignature> revocationSignature = Optional.empty();

        for (Object obj = pgpFact.nextObject(); obj != null; obj = pgpFact.nextObject()) {
            if (obj instanceof PGPPublicKeyRing) {
                PGPPublicKeyRing ring = (PGPPublicKeyRing) obj;
                if (keyId.getKeyFromRing(ring) != null) {
                    publicKeyRing = Optional.of(ring);
                }
            } else if (obj instanceof PGPSignatureList) {
                // we have only signatures without public keys ...
                PGPSignatureList signatureList = (PGPSignatureList) obj;
                revocationSignature = StreamSupport.stream(signatureList.spliterator(), false)
                        .filter(s -> s.getSignatureType() == PGPSignature.KEY_REVOCATION)
                        .filter(s -> s.getKeyID() == keyId.getId())
                        .findAny();
            } else {
                LOGGER.warn("Invalid object item {} for keyId: {}", obj.getClass().getName(), keyId);
            }
        }

        if (publicKeyRing.isPresent()) {
            verifyPublicKeyRing(publicKeyRing.get());
            PGPPublicKey key = keyId.getKeyFromRing(publicKeyRing.get());
            if (key.hasRevocation() && !revocationSignature.isPresent()) {
                Iterator<PGPSignature> signaturesOfType = key.getSignaturesOfType(PGPSignature.KEY_REVOCATION);
                if (signaturesOfType.hasNext()) {
                    revocationSignature = Optional.of(signaturesOfType.next());
                }
            }
        }



        return PublicKeyRingPack.builder()
                .publicKeyRing(publicKeyRing.orElse(null))
                .revocationSignature(revocationSignature.orElse(null))
                .build();
    }

    /**
     * Validate signatures for subKeys in given key ring.
     *
     * @param publicKeyRing keys to verify
     */
    private static void verifyPublicKeyRing(PGPPublicKeyRing publicKeyRing) {

        StreamSupport.stream(publicKeyRing.spliterator(), false)
                .filter(key -> !key.isMasterKey())
                .forEach(key -> Try.run(() -> verifySigForSubKey(key, publicKeyRing)).get());
    }

    private static void verifySigForSubKey(PGPPublicKey subKey, PGPPublicKeyRing publicKeyRing) throws PGPException {

        int signatureTypeToCheck = subKey.hasRevocation()
                ? PGPSignature.SUBKEY_REVOCATION : PGPSignature.SUBKEY_BINDING;

        AtomicBoolean hasValidSignature = new AtomicBoolean(false);

        Iterator<?> it = subKey.getSignaturesOfType(signatureTypeToCheck);
        it.forEachRemaining(s -> Try.run(() -> {
                    PGPSignature sig = (PGPSignature) s;

                    PGPPublicKey masterKey = publicKeyRing.getPublicKey(sig.getKeyID());
                    if (masterKey != null) {
                        sig.init(new BcPGPContentVerifierBuilderProvider(), masterKey);
                        if (sig.verifyCertification(masterKey, subKey)) {
                            hasValidSignature.set(true);
                        } else {
                            LOGGER.debug("Invalid signature [{}] type: {} for subKey: {}",
                                    sig.getCreationTime(), sig.getSignatureType(), fingerprint(subKey));
                        }
                    } else {
                        throw new PGPException(
                                String.format("Signature type: %d Not found key 0x%016X for subKeyId: %s",
                                        sig.getSignatureType(), sig.getKeyID(), fingerprint(subKey)));
                    }
                }).get()
        );

        if (!hasValidSignature.get()) {
            throw new PGPException(String.format("No valid signature type: %d for subKey: %s",
                    signatureTypeToCheck, fingerprint(subKey)));
        }
    }
}
