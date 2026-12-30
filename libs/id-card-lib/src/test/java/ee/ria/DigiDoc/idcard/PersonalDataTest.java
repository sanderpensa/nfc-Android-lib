package ee.ria.DigiDoc.idcard;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import java.time.LocalDate;

/**
 * Pins the {@link PersonalData} schema: every accessor returns what
 * {@link PersonalData#create} was given. Catches accidental field
 * renames or argument-order changes in the factory.
 */
public final class PersonalDataTest {

    @Test
    public void create_preservesAllFields() {
        LocalDate dob = LocalDate.of(1985, 3, 15);
        LocalDate doc = LocalDate.of(2030, 5, 1);
        PersonalData pd = PersonalData.create(
                "Tamm", "Mari", "EST",
                dob, "48503150000", "AB1234567",
                doc, CardType.LATVIA_IDEMIA);

        assertThat(pd.surname()).isEqualTo("Tamm");
        assertThat(pd.givenNames()).isEqualTo("Mari");
        assertThat(pd.citizenship()).isEqualTo("EST");
        assertThat(pd.dateOfBirth()).isEqualTo(dob);
        assertThat(pd.personalCode()).isEqualTo("48503150000");
        assertThat(pd.documentNumber()).isEqualTo("AB1234567");
        assertThat(pd.documentExpiryDate()).isEqualTo(doc);
        assertThat(pd.cardType()).isEqualTo(CardType.LATVIA_IDEMIA);
    }

    /**
     * Every field a card may decline to state is nullable, and null is what
     * "did not state it" looks like.
     *
     * <p>Citizenship is the one worth pinning: Latvian cards do not expose it over
     * NFC, and null is how that is said. An empty string would read as "the card
     * said nothing" — a different claim, and not the true one.
     */
    @Test
    public void create_acceptsNullableFieldsAsNull() {
        PersonalData pd = PersonalData.create(
                "X", "Y", /*citizenship*/ null,
                /*dateOfBirth*/ null, "00000000000", "XX000000",
                /*documentExpiryDate*/ null,
                CardType.LATVIA_IDEMIA);

        assertThat(pd.citizenship()).isNull();
        assertThat(pd.dateOfBirth()).isNull();
        assertThat(pd.documentExpiryDate()).isNull();
    }

    /** The Estonian shape: a document expiry, and a citizenship the card states. */
    @Test
    public void create_estonianCardStatesCitizenshipAndDocumentExpiry() {
        PersonalData pd = PersonalData.create(
                "X", "Y", "EST",
                LocalDate.of(1990, 1, 1), "00000000000", "XX000000",
                LocalDate.of(2030, 1, 1), CardType.ID1);

        assertThat(pd.citizenship()).isEqualTo("EST");
        assertThat(pd.documentExpiryDate()).isEqualTo(LocalDate.of(2030, 1, 1));
    }

    /** Two reads of the same card are equal, and a difference in any one field is not. */
    @Test
    public void equals_comparesEveryField() {
        LocalDate dob = LocalDate.of(1990, 1, 1);
        LocalDate doc = LocalDate.of(2030, 1, 1);
        PersonalData pd = PersonalData.create("A", "B", "EST", dob, "1", "2", doc, CardType.ID1);
        PersonalData same = PersonalData.create("A", "B", "EST", dob, "1", "2", doc, CardType.ID1);

        assertThat(pd).isEqualTo(same);
        assertThat(pd.hashCode()).isEqualTo(same.hashCode());
        assertThat(pd).isNotEqualTo(null);
        assertThat(pd).isNotEqualTo(PersonalData.create("X", "B", "EST", dob, "1", "2", doc, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "X", "EST", dob, "1", "2", doc, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "B", null, dob, "1", "2", doc, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "B", "EST", null, "1", "2", doc, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "B", "EST", dob, "X", "2", doc, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "B", "EST", dob, "1", "X", doc, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "B", "EST", dob, "1", "2", null, CardType.ID1));
        assertThat(pd).isNotEqualTo(PersonalData.create("A", "B", "EST", dob, "1", "2", doc, CardType.THALES));
    }

    @Test
    public void create_refusesNullInAFieldEveryCardStates() {
        assertThrows(NullPointerException.class, () -> PersonalData.create(
                null, "B", "EST", null, "1", "2", null, CardType.ID1));
        assertThrows(NullPointerException.class, () -> PersonalData.create(
                "A", null, "EST", null, "1", "2", null, CardType.ID1));
        assertThrows(NullPointerException.class, () -> PersonalData.create(
                "A", "B", "EST", null, null, "2", null, CardType.ID1));
        assertThrows(NullPointerException.class, () -> PersonalData.create(
                "A", "B", "EST", null, "1", null, null, CardType.ID1));
        assertThrows(NullPointerException.class, () -> PersonalData.create(
                "A", "B", "EST", null, "1", "2", null, null));
    }
}
