"""Regression tests for the A57 cost filter and profile exclusions."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'tools/recomp'))
from a57_select import choose, counts, hints_for, observed, policy


class SelectionTest(unittest.TestCase):
    def test_cost(self):
        for row in [(12, 4, 2, 1), (10, 4, 2, 1), (9, 5, 2, 1), (8, 3, 3, 1), (9, 3, 1, 2)]:
            self.assertEqual(choose({'f': (10, 4, 2, 1)}, {'f': row}), [])
        self.assertEqual(choose({'f': (10, 4, 2, 1)}, {'f': (9, 4, 2, 1)}), ['f'])
        with self.assertRaises(ValueError):
            choose({}, {'f': (1, 1, 1, 1)})

    def test_assembly(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)/'calls.s'
            path.write_text('__imp__sub_00011000:\n\tstp x1,x2,[sp] // Folded Spill\n'
                            '\tblr x9\n\tbl sub_00011200\n\tret\n.Lfunc_end0:\n')
            self.assertEqual(counts(path), {'__imp__sub_00011000': (4, 1, 2, 1)})

    def test_gate(self):
        self.assertIn('auto_callers=[]', policy([]))
        self.assertNotIn('auto_callers=', policy())
        self.assertIn('auto_callers=[0x00011000]', policy(['__imp__sub_00011000']))

    def test_profile(self):
        with tempfile.TemporaryDirectory() as name:
            d = Path(name)
            (d/'x86_recomp_shared.h').write_text('X86_EXTERN_FUNC(sub_00011100);')
            (d/'x86_func_mapping.cpp').write_text('')
            src = d/'x86_recomp.0.cpp'
            src.write_text('X86_FUNC(__imp__sub_00011000) {\n // 00011004 call eax\n x86_icall(ctx, base, t);\n}')
            log = d/'profile.log'
            text = ('icall-profile: begin thread=A snapshot=4000 pairs=1 dropped=0 rows=1 start=0\n'
                    'icall-profile: row thread=A snapshot=4000 pc=11004 target=11100 count=3800 site_total=4000\n'
                    'icall-profile: end thread=A snapshot=4000\n')
            log.write_text(text)
            hints = observed(log, d)
            self.assertIn('target=0x11100', hints_for(hints))
            self.assertEqual(hints_for(hints, set()), '')
            for variant in [text.replace('3800', '2000'), text.replace('dropped=0','dropped=1'),
                            text.replace('11100', '11200')]:
                log.write_text(variant)
                self.assertEqual(observed(log, d), {})
            log.write_text(text)
            src.write_text(src.read_text().replace(' x86_icall', ' if (t == 0) x86_icall'))
            self.assertEqual(observed(log, d), {})


if __name__ == '__main__':
    unittest.main()
