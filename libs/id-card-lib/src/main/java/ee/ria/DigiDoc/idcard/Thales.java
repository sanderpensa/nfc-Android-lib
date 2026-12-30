/*
 * Copyright 2017 - 2025 Riigi Infosüsteemi Amet
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 *
 */

package ee.ria.DigiDoc.idcard;

import static ee.ria.DigiDoc.idcard.TLV.parseTLVRecursive;
import static org.bouncycastle.util.Arrays.concatenate;

import android.util.SparseArray;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import ee.ria.DigiDoc.smartcardreader.ApduResponseException;
import ee.ria.DigiDoc.smartcardreader.SmartCardReader;
import ee.ria.DigiDoc.smartcardreader.SmartCardReaderException;

class Thales implements Token {

    private static final Map<CertificateType, byte[]> CERT_MAP = new HashMap<>();
    static {
        CERT_MAP.put(CertificateType.AUTHENTICATION, new byte[] {(byte) 0xAD, (byte) 0xF1, 0x34, 0x11});
        CERT_MAP.put(CertificateType.SIGNING, new byte[] {(byte) 0xAD, (byte) 0xF2, 0x34, (byte) 0x21});
    }

    protected static final Map<CodeType, Byte> VERIFY_PIN_MAP = new HashMap<>();
    static {
        VERIFY_PIN_MAP.put(CodeType.PIN1, (byte) 0x81);
        VERIFY_PIN_MAP.put(CodeType.PIN2, (byte) 0x82);
        VERIFY_PIN_MAP.put(CodeType.PUK, (byte) 0x83);
    }

    protected final SmartCardReader reader;

    /**
     * The last GET DATA answer per code, for the life of this token.
     *
     * <p>Retry counter and changed flag live in one response, and {@link
     * #pinChangedFlag} and {@link #codeRetryCounter} each want one tag of it — so
     * asking for both, as a diagnostic does, is one read rather than two. Cleared
     * before any APDU that can change either value; a token lives one tap, so
     * nothing else can.
     */
    private final Map<CodeType, byte[]> pinStatus = new EnumMap<>(CodeType.class);

    Thales(SmartCardReader reader) {
        this.reader = reader;
    }

    @Override
    public CardType cardType() {
        return CardType.THALES;
    }

    @Override
    public PersonalData personalData() throws SmartCardReaderException {
        byte[] bytes = new byte[] {(byte) 0xDF,(byte) 0xDD};
        reader.transmit(0x00, 0xA4, 0x08, 0x0C, bytes, null);
        SparseArray<String> data = new SparseArray<>();
        for (int i = 1; i <= 8; i++) {
            byte[] record = readFile(0x02, new byte[] {0x50, (byte) i});
            data.put(i, new String(record, StandardCharsets.UTF_8).trim());
        }
        return PersonalDataParser.parse(data, CardType.THALES);
    }

    @Override
    public byte[] certificate(CertificateType type) throws SmartCardReaderException {
        // One hardcoded path, unlike Idemia.certificate(): no DER validation and no
        // fallback. Known gap, not yet a problem — no Thales personalisation has
        // been seen that keeps its certificates elsewhere. It is the same shape as
        // the LV bug that motivated the layered lookup, so if a Thales card ever
        // turns up with a placeholder here, this is the place to fix.
        //
        // Left alone deliberately rather than by omission: applying the IDEMIA
        // mechanism here would put the most intricate code in the lookup — DER
        // validation, the fallback ladder, the PKCS#15 walk — on the critical path
        // for a card family that has never needed it, where today a bug in any of
        // it cannot break a working tap.
        return readFile(0x08, CERT_MAP.get(type));
    }

    private byte[] readFile(int p1, byte[] bytes) throws SmartCardReaderException {
        int size = 0xE5;
        byte[] fci = reader.transmit(0x00, 0xA4, p1, 0x04, bytes, null);

        List<TLV> records = parseTLVRecursive(fci);

        for (TLV record : records) {
            int tag = record.getTag();
            if (tag == 0x80 || tag == 0x81) {
                byte[] value = record.getValue();
                if (value != null && value.length >= 2) {
                    size = ((value[0] & 0xFF) << 8) | (value[1] & 0xFF);
                }
            }
        }

        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        while (stream.size() < size) {
            int offset = stream.size();
            int remaining = size - offset;
            int le = Math.min(0xE5, remaining); // read max 0xE7 bytes or what's left
            try {
                byte[] response = reader.transmit(0x00, 0xB0, offset >> 8, offset & 0xFF, null, le);
                stream.write(response);
            } catch (ApduResponseException e) {
                if (e.sw1 == (byte)0x6B && e.sw2 == (byte)0x00) {
                    break;
                } else {
                    throw new SmartCardReaderException(e);
                }
            } catch (IOException e) {
                throw new SmartCardReaderException(e);
            }
        }
        return stream.toByteArray();
    }

    /** The first byte of {@code tag} inside the A0 template, or null where the card sent no such tag. */
    private static Integer tagValue(byte[] data, int tag) {
        TLV info = TLV.from(data);
        if (info != null && (info.getTag() & 0xFF) == 0xA0) {
            List<TLV> records = parseTLVRecursive(data);
            for (TLV record : records) {
                if ((record.getTag() & 0xFFFF) == tag && record.getValue().length > 0) {
                    return record.getValue()[0] & 0xFF;
                }
            }
        }
        return null;
    }

    @Override
    public int pinChangedFlag(CodeType type) throws SmartCardReaderException {
        Integer flag = tagValue(getData(type), 0xDF2F);
        // DF2F = 00 is the card stating PIN2 is still the issued one, and a Thales
        // card refuses to sign until it has been changed — that is what the gates on
        // this value enforce. An absent tag is no such statement, so it reads as
        // changed and the card, which enforces the rule itself, gives the answer.
        // The same default as the iOS library.
        return flag == null ? 1 : flag;
    }

    @Override
    public int codeRetryCounter(CodeType type) throws SmartCardReaderException {
        Integer retries = tagValue(getData(type), 0xDF21);
        if (retries == null) {
            // A blocked PIN answers DF21 = 00 (measured, CARD_VARIANTS.md §8.5), so a
            // missing tag is not "blocked" — it is an answer this code cannot read.
            throw new SmartCardReaderException(
                    type + " retry counter: card answered without DF21");
        }
        return retries;
    }

    private byte[] getData(CodeType type) throws SmartCardReaderException {
        byte[] cached = pinStatus.get(type);
        if (cached != null) {
            return cached;
        }
        byte[] data = reader.transmit(0x00, 0xCB, 0x00, 0xFF, new byte[] {(byte) 0xA0, 0x03, (byte) 0x83, 0x01, Objects.requireNonNull(VERIFY_PIN_MAP.get(type))}, 0x00);
        pinStatus.put(type, data);
        return data;
    }

    /**
     * Before any VERIFY, CHANGE or RESET RETRY COUNTER: whatever it does, the card's
     * answer is stale.
     *
     * <p>Every code's answer, not the one named. RESET RETRY COUNTER through the PUK
     * moves the PUK's counter and the target PIN's together, so there is no code whose
     * answer one of these APDUs is guaranteed to have left alone.
     */
    private void forgetPinStatus() {
        pinStatus.clear();
    }

    @Override
    public void changeCode(CodeType type, byte[] currentCode, byte[] newCode) throws SmartCardReaderException {
        if (type.equals(CodeType.PUK)) {
            throw new SmartCardReaderException("Cannot change PUK code");
        }
        forgetPinStatus();
        try {
            reader.transmit(0x00, 0x24, 0x00, Objects.requireNonNull(VERIFY_PIN_MAP.get(type)), concatenate(code(currentCode), code(newCode)), null);
        } catch (ApduResponseException e) {
            handleApduResponseException(type, e);
        }
    }

    @Override
    public void unblockAndChangeCode(byte[] pukCode, CodeType type, byte[] newCode) throws SmartCardReaderException {
        if (type.equals(CodeType.PUK)) {
            throw new SmartCardReaderException("Cannot unblock and change PUK code");
        }
        forgetPinStatus();
        try {
            reader.transmit(0x00, 0x2C, pukCode == null ? 0x02 : 0x00, Objects.requireNonNull(VERIFY_PIN_MAP.get(type)), concatenate(code(pukCode), code(newCode)), null);
        } catch (ApduResponseException e) {
            handleApduResponseException(CodeType.PUK, e);
        }
    }

    /**
     * Stage a security environment.
     *
     * <p>Thales stays on this rather than the {@code SecurityEnvironment}
     * resolution the IDEMIA cards use, deliberately. The algorithm reference here is
     * derived from the digest length by the caller, so it already adapts to the hash
     * in hand; resolution answers one algorithm per key and operation, which would
     * send the SHA-384 reference for a SHA-256 digest. {@code algo} is also allowed
     * to be {@code null} — decipher sends no {@code 80} object at all, which that
     * type cannot express.
     */
    private void setSecEnv(byte mode, byte[] algo, byte keyRef) throws SmartCardReaderException {
        byte[] data = algo != null ? TLV.encodeTLV(0x80, algo) : new byte[] {};
        reader.transmit(0x00, 0x22, 0x41, mode, concatenate(data, TLV.encodeTLV(0x84, new byte[] {keyRef})), null);
    }

    private byte[] sign(CodeType type, byte[] pin, byte keyRef, byte[] hash) throws SmartCardReaderException {
        verifyCode(type, pin);
        setSecEnv((byte) 0xB6, new byte[] {(byte) (0x24 + hash.length)}, keyRef);

        reader.transmit(0x00, 0x2A, 0x90, 0xA0, TLV.encodeTLV(0x90, hash), null);
        return reader.transmit(0x00, 0x2A, 0x9E, 0x9A, null, 0x00);
    }

    @Override
    public byte[] calculateSignature(byte[] pin2, byte[] hash, boolean ecc) throws SmartCardReaderException {
        if (pinChangedFlag(CodeType.PIN2) == 0) {
            throw new SmartCardReaderException("PIN2 has not been changed, operation not allowed");
        }
        return sign(CodeType.PIN2, pin2, (byte) 0x05, hash);
    }

    @Override
    public byte[] authenticate(byte[] pin1, byte[] token) throws SmartCardReaderException {
        return sign(CodeType.PIN1, pin1, (byte) 0x01, token);
    }

    @Override
    public byte[] decrypt(byte[] pin1, byte[] data, boolean ecc) throws SmartCardReaderException {
        // Checked before the PIN: concatenate() skips a null array, so the card would
        // get a decipher command without a cryptogram.
        Objects.requireNonNull(data, "data");
        verifyCode(CodeType.PIN1, pin1);
        setSecEnv((byte) 0xB8, null, (byte) 0x01);
        byte[] prefix = new byte[] {0x00};
        return reader.transmit(0x00, 0x2A, 0x80, 0x86, concatenate(prefix, data), 0x00);
    }

    private void verifyCode(CodeType type, byte[] code) throws SmartCardReaderException {
        forgetPinStatus();
        try {
            reader.transmit(0x00, 0x20, 0x00, Objects.requireNonNull(VERIFY_PIN_MAP.get(type)), code(code), null);
        } catch (ApduResponseException e) {
            handleApduResponseException(type, e);
        }
    }

    private void handleApduResponseException(CodeType type, ApduResponseException e) throws SmartCardReaderException {
        if (e.sw1 == 0x63 || (e.sw1 == 0x69 && e.sw2 == (byte) 0x83) || (e.sw1 == 0x69 && e.sw2 == (byte) 0x84)) {
            if (e.sw2 == (byte) 0xC2) {
                throw new CodeVerificationException(type, 2);
            } else if (e.sw2 == (byte) 0xC1) {
                throw new CodeVerificationException(type, 1);
            }
            throw new CodeVerificationException(type, 0);
        }
        throw e;
    }

    protected void selectMainAid() throws SmartCardReaderException {
        reader.transmit(0x00, 0xA4, 0x04, 0x00, new byte[] {(byte)0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35}, null);
    }

    /** Thales pads the twelve-byte code field with {@code 0x00}. */
    private static byte[] code(byte[] code) throws CodeFormatException {
        return Codes.padded(code, (byte) 0x00);
    }
}
