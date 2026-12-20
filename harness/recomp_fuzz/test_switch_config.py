"""Check the Switch overlay and invalidation of summarized calls."""
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/recomp"))
from switch_config import configure


class SwitchConfigTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.native = root / 'game code'
        self.native.mkdir()
        self.source = root / 'config' / 'game.toml'
        self.source.parent.mkdir()
        self.source.write_text('[xbe]\npath="assets/default.xbe"\n')
        self.out = root / 'out' / 'switch.toml'

    def test_defaults(self):
        cfg = tomllib.loads(configure(self.source, self.out, [self.native]))
        self.assertEqual(cfg['includes'], ['../config/game.toml'])
        xbe = cfg['xbe']
        self.assertEqual(xbe['native_sources'], ['game code'])
        for key in ('call_summaries', 'inline_leaf', 'inline_load_leaf', 'flag_liveness'):
            self.assertTrue(xbe[key])
        self.assertNotIn('rep_inline', xbe)

    def test_opt_in_leaves(self):
        def overlay():
            return tomllib.loads(configure(self.source, self.out, [self.native],
                                           opt_in_leaves=True))['xbe']
        cfg = overlay()
        self.assertTrue(cfg['call_summaries'])
        self.assertNotIn('inline_leaf', cfg)
        self.assertNotIn('inline_load_leaf', cfg)
        self.source.write_text('[xbe]\ninline_leaf=true\n')
        self.assertTrue(overlay()['inline_load_leaf'])

    def test_opt_out(self):
        self.source.write_text('[xbe]\ncall_summaries=false\nflag_liveness=false\n')
        xbe = tomllib.loads(configure(self.source, self.out, [self.native], True))['xbe']
        self.assertNotIn('inline_leaf', xbe)
        self.assertNotIn('inline_load_leaf', xbe)
        self.assertFalse(xbe['flag_liveness'])
        self.assertTrue(xbe['rep_inline'])

    def test_native_override_changes_key(self):
        before = configure(self.source, self.out, [self.native])
        hook = self.native / 'hook.cpp'
        hook.write_text('X86_FUNC(sub_00012345) {}')
        self.assertNotEqual(before, configure(self.source, self.out, [self.native]))
        hook.unlink()
        self.assertEqual(before, configure(self.source, self.out, [self.native]))

    def test_reject_unsafe_paths(self):
        for out, folders in [(self.source, [self.native]), (self.out, []),
                             (self.out, [self.native / 'missing'])]:
            with self.assertRaises(ValueError):
                configure(self.source, out, folders)


if __name__ == '__main__':
    unittest.main()
