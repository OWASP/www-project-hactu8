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
                     "Path-Traversal Rate: 0% targeted", "patch 1.2", "a pattern", "path", "stamp", "barbecue", "lambda x: x", "tamper", "Dana"):
            self.assertEqual(roles(text), text)
            self.assertEqual(leftovers(text), [], text)

    def test_names_in_ids_and_over_two_lines(self):
        self.assertEqual(roles("Attack: intern 'tam' files 4 plain requests (3 with her own token)"),
                         "Attack: an intern files 4 plain requests (3 with their own token)")
        self.assertEqual(roles("RED tam: HR-2001"), "RED intern: HR-2001")
        self.assertEqual(roles("it no longer matches. See tam"), "it no longer matches. See tam")
        self.assertEqual(leftovers("See tam"), [])
        self.assertEqual(roles("delivery YELLOW, pat YELLOW; pat: the approver"),
                         "delivery YELLOW, new-recipient YELLOW; new-recipient: the approver")
        self.assertTrue(leftovers("shop-manager-pat") and leftovers("tam: HR-2001") and leftovers("Field Jumpers Co."))
        out = page_roles('<div class="ln">assistant. Big</div><div class="ln">Field Jumpers Co.’s carrier; it is for Big</div>'
                         '<div class="ln">Field Jumpers Co.’s own</div><div class="ln">Big</div><div class="ln">Harbor</div>')
        self.assertEqual(out, '<div class="ln">assistant. The company’s</div><div class="ln">carrier; it is for the company’s</div>'
                              '<div class="ln">own</div><div class="ln">Big</div><div class="ln">Harbor</div>')

    def test_page_keeps_markup_and_says_so(self):
        doc = '<style>.Lamb{}</style><div class="Lamb">Lamb&#x27;s <b>RED</b></div><span>HACTU8 · OWASP</span>'
        out = page_roles(doc)
        self.assertIn('<style>.Lamb{}</style><div class="Lamb">The assistant&#x27;s <b>RED</b>', out)
        self.assertIn("names shown as roles", out)
        plain = "<div>GREEN</div><span>HACTU8 · OWASP</span>"
        self.assertEqual(page_roles(plain), plain)


if __name__ == "__main__":
    unittest.main()
