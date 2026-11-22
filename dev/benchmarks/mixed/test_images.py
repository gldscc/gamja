from types import SimpleNamespace
import unittest

from lab import unintended_image_alias


class ImageIdentityTests(unittest.TestCase):
    def test_alias_is_rejected_only_for_an_image_comparison(self):
        args = SimpleNamespace(image="fixture:before", candidate_image="fixture:after",
                               candidate_env=[], candidate_write_and_flush=False,
                               banked_baseline=False, embedded_block_pool=False)
        self.assertTrue(unintended_image_alias(args, "same", "same"))
        self.assertFalse(unintended_image_alias(args, "base", "different"))
        args.candidate_env.append("GAMJA_CONFIG__STORAGE__JOURNAL_WAIT_MS=8")
        self.assertFalse(unintended_image_alias(args, "same", "same"))
        args.candidate_env.clear()
        args.candidate_image = args.image
        self.assertFalse(unintended_image_alias(args, "same", "same"))
