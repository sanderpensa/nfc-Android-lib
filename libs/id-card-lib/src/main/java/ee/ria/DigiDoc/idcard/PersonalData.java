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

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.time.LocalDate;
import java.util.Objects;

/**
 * Personal data file contents.
 *
 * <p><b>What the card's own personal-data files state, and nothing else.</b> A field
 * belongs here because at least one card model reads it from a file; a model that
 * does not state it answers {@code null}. Certificate facts — the subject's country,
 * a validity window — are not personal data and are not here: a caller wanting them
 * has the certificate, from {@link Token#certificate}.
 *
 * <p>One exception, called out where it happens: Latvian cards fill
 * {@code surname}, {@code givenNames} and {@code documentNumber} from their
 * authentication certificate, because those are fields other models do state and the
 * LV card states them nowhere else. See {@code LatvianPersonalDataParser}.
 */
public final class PersonalData {

    private final String surname;
    private final String givenNames;
    @Nullable private final String citizenship;
    @Nullable private final LocalDate dateOfBirth;
    private final String personalCode;
    private final String documentNumber;
    @Nullable private final LocalDate documentExpiryDate;
    private final CardType cardType;

    private PersonalData(String surname, String givenNames,
                         @Nullable String citizenship, @Nullable LocalDate dateOfBirth,
                         String personalCode, String documentNumber,
                         @Nullable LocalDate documentExpiryDate, CardType cardType) {
        this.surname = Objects.requireNonNull(surname, "surname");
        this.givenNames = Objects.requireNonNull(givenNames, "givenNames");
        this.citizenship = citizenship;
        this.dateOfBirth = dateOfBirth;
        this.personalCode = Objects.requireNonNull(personalCode, "personalCode");
        this.documentNumber = Objects.requireNonNull(documentNumber, "documentNumber");
        this.documentExpiryDate = documentExpiryDate;
        this.cardType = Objects.requireNonNull(cardType, "cardType");
    }

    static PersonalData create(String surname, String givenNames,
                               @Nullable String citizenship, @Nullable LocalDate dateOfBirth,
                               String personalCode, String documentNumber,
                               @Nullable LocalDate documentExpiryDate, CardType cardType) {
        return new PersonalData(surname, givenNames, citizenship,
                dateOfBirth, personalCode, documentNumber, documentExpiryDate, cardType);
    }

    public String surname() {
        return surname;
    }

    public String givenNames() {
        return givenNames;
    }

    /**
     * Cardholder's citizenship.
     *
     * <p>Null rather than an empty string where a card does not state it: "did not
     * say" and "said nothing" are different answers, and only the first is true.
     */
    @Nullable
    public String citizenship() {
        return citizenship;
    }

    @Nullable
    public LocalDate dateOfBirth() {
        return dateOfBirth;
    }

    public String personalCode() {
        return personalCode;
    }

    public String documentNumber() {
        return documentNumber;
    }

    /**
     * Expiry date of the physical document, as printed on the card.
     *
     * <p>Not a certificate's validity window — a card can outlive its certificates,
     * and the two answer different questions.
     */
    @Nullable
    public LocalDate documentExpiryDate() {
        return documentExpiryDate;
    }

    public CardType cardType() {
        return cardType;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof PersonalData)) {
            return false;
        }
        PersonalData that = (PersonalData) other;
        return surname.equals(that.surname)
                && givenNames.equals(that.givenNames)
                && Objects.equals(citizenship, that.citizenship)
                && Objects.equals(dateOfBirth, that.dateOfBirth)
                && personalCode.equals(that.personalCode)
                && documentNumber.equals(that.documentNumber)
                && Objects.equals(documentExpiryDate, that.documentExpiryDate)
                && cardType == that.cardType;
    }

    @Override
    public int hashCode() {
        return Objects.hash(surname, givenNames, citizenship, dateOfBirth,
                personalCode, documentNumber, documentExpiryDate, cardType);
    }

    @NonNull
    @Override
    public String toString() {
        return "PersonalData{"
                + "surname=" + surname
                + ", givenNames=" + givenNames
                + ", citizenship=" + citizenship
                + ", dateOfBirth=" + dateOfBirth
                + ", personalCode=" + personalCode
                + ", documentNumber=" + documentNumber
                + ", documentExpiryDate=" + documentExpiryDate
                + ", cardType=" + cardType
                + "}";
    }
}
