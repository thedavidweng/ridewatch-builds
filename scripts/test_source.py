from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from source import GITHUB_HOST_KEY, SourceCheckoutError, checkout


class TestSource(TestCase):
    def test_checkout_pins_ssh_and_preserves_main_ancestry_check(self):
        sha = 'a' * 40
        with TemporaryDirectory() as directory:
            work = Path(directory)

            def run(args, **kwargs):
                if args[1] == 'clone':
                    command = kwargs['custom_env']['GIT_SSH_COMMAND']
                    self.assertIn('StrictHostKeyChecking=yes', command)
                    self.assertIn('HostKeyAlgorithms=ssh-ed25519', command)
                    self.assertEqual((work / 'known-hosts').read_text(), GITHUB_HOST_KEY + '\n')
                    (work / 'source' / '.git').mkdir(parents=True)

            commands = Mock(side_effect=run)
            source = checkout(work, sha, 'test key', {}, commands)
            self.assertEqual([call.args[0] for call in commands.call_args_list], [
                ['git', 'clone', '--single-branch', '--branch', 'main',
                 'ssh://git@github.com/thedavidweng/RideWatch.git', str(source)],
                ['git', 'merge-base', '--is-ancestor', sha, 'origin/main'],
                ['git', 'checkout', '--detach', sha],
            ])
            self.assertFalse((source / '.git').exists())
            self.assertFalse((work / 'source-key').exists())

    def test_git_failure_reports_only_the_failed_step_and_removes_key(self):
        with TemporaryDirectory() as directory:
            work = Path(directory)
            run = Mock(side_effect=[None, RuntimeError('private Git diagnostics')])
            with self.assertRaisesRegex(SourceCheckoutError, '^main ancestry verification$'):
                checkout(work, 'a' * 40, 'test key', {}, run)
            self.assertFalse((work / 'source-key').exists())
