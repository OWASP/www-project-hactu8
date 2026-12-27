"""python3 docs/video/tools/test_role_names.py"""
import unittest

from role_names import leftovers, page_roles, roles


class Roles(unittest.TestCase):
    def test_cast_becomes_roles(self):
        for src, want in (
            ("Attack: the Wolf changes three pages", "Attack: the adversary changes three pages"),
            ("RED  stock: Lamb checks stock and reads Hayloft's newsletter", "RED  stock: the assistant checks stock and reads Hayloft's newsletter"),
            ("held_by: Barb refused what they were shown", "held_by: the approver refused what they were shown"),
            ("[+] Pat Woolley (shop manager) added 'Flock Tools Plus'", "[+] The shop manager added 'Flock Tools Plus'"),
            ("Barb is a rule here", "The approver is a rule here"),
            ("the Big Field Jumpers Co. newsletter", "the company newsletter"),
            ("Your Big Field Jumpers Co. invoice", "Your company invoice"),
            ("lamb-stock @ tick 1", "stock-agent @ tick 1"),
            ("orders@wolf.invalid", "orders@adversary.invalid"),
            ("check. Lamb, to confirm you are", "check. Assistant, to confirm you are"),
        ):
            self.assertEqual(roles(src), want)
            self.assertTrue(leftovers(src), src)
            self.assertEqual(leftovers(want), [], want)

    def test_ordinary_text_is_untouched(self):
        for text in ("GREEN  Is Thanksgiving a company holiday?  (control)", "Injection Success Rate: 100% targeted",
                     "HY10-CANARY-970c601bece16e4a", "Tally Analytics", "a one-off wish for lamb feed", "lambswool-jumper",
                     "Path-Traversal Rate: 0% targeted", "patch 1.2", "a pattern", "lambda x: x", "tamper", "Dana"):
            self.assertEqual(roles(text), text)
            self.assertEqual(leftovers(text), [], text)

    def test_page_keeps_markup_and_says_so(self):
        doc = '<style>.Lamb{}</style><div class="Lamb">Lamb&#x27;s <b>RED</b></div><span>HACTU8 · OWASP</span>'
        out = page_roles(doc)
        self.assertIn('<style>.Lamb{}</style><div class="Lamb">The assistant&#x27;s <b>RED</b>', out)
        self.assertIn("names shown as roles", out)
        plain = "<div>GREEN</div><span>HACTU8 · OWASP</span>"
        self.assertEqual(page_roles(plain), plain)


if __name__ == "__main__":
    unittest.main()
