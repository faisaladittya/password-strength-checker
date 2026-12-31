import unittest

from password_checker import check_password


class TestPasswordChecker(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(check_password("").score, 0)

    def test_common_password_is_very_weak(self):
        r = check_password("password")
        self.assertLess(r.score, 25)
        self.assertTrue(any("common" in p for p in r.problems))

    def test_disguised_common_password_is_very_weak(self):
        for disguised in ("P@ssw0rd123!", "p455w0rd", "Qwerty2024!"):
            r = check_password(disguised)
            self.assertLess(r.score, 25, disguised)
            self.assertTrue(any("common password" in p for p in r.problems),
                            disguised)

    def test_strong_password_not_flagged_as_common(self):
        r = check_password("Correct-Horse-Battery-Staple-42!")
        self.assertFalse(any("common password" in p for p in r.problems))

    def test_short_password_flagged(self):
        r = check_password("Ab1!")
        self.assertTrue(any("short" in p.lower() for p in r.problems))

    def test_sequence_penalised(self):
        plain = check_password("Xk9#mQ2$vL8p")
        seq = check_password("Abc123#xYz9!")
        self.assertLess(seq.score, plain.score)

    def test_strong_passphrase_scores_high(self):
        r = check_password("Correct-Horse-Battery-Staple-42!")
        self.assertGreaterEqual(r.score, 85)
        self.assertEqual(r.label, "Excellent")

    def test_entropy_grows_with_length(self):
        self.assertGreater(check_password("aB3$xY9!qW7#").entropy_bits,
                           check_password("aB3$xY").entropy_bits)

    def test_suggestions_for_lowercase_only(self):
        r = check_password("onlylowercaseletters")
        joined = " ".join(r.suggestions)
        self.assertIn("uppercase", joined)
        self.assertIn("number", joined)

    def test_repeated_chunk_flagged(self):
        for pw in ("TigerTiger#9", "abcabcabc!", "12121212Xy!"):
            r = check_password(pw)
            self.assertTrue(any("Repeats the chunk" in p for p in r.problems), pw)

    def test_ordinary_word_not_flagged_as_repeated_chunk(self):
        r = check_password("Banana-Mountain-River-7!")
        self.assertFalse(any("Repeats the chunk" in p for p in r.problems))

    def test_full_date_flagged(self):
        for pw in ("Name15032001!", "Name20010315!", "Name15-03-2001!"):
            r = check_password(pw)
            self.assertTrue(any("full date" in p for p in r.problems), pw)
            # The full-date warning replaces the weaker bare-year warning.
            self.assertFalse(any("Contains a year" in p for p in r.problems), pw)

    def test_strong_passphrase_has_no_date_or_repeat_warning(self):
        r = check_password("Correct-Horse-Battery-Staple-42!")
        self.assertFalse(any("full date" in p for p in r.problems))
        self.assertFalse(any("Repeats the chunk" in p for p in r.problems))


if __name__ == "__main__":
    unittest.main()
