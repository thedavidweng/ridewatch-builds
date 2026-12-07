"""Check out only a reviewed private main commit, without retaining Git credentials."""
import shlex
import shutil


# https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
GITHUB_HOST_KEY = 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'


class SourceCheckoutError(RuntimeError):
    pass


def checkout(work, sha, deploy_key, env, run):
    def git(step, args, **kwargs):
        try:
            run(['git', *args], **kwargs)
        except (OSError, RuntimeError) as error:
            raise SourceCheckoutError(step) from error

    key = work / 'source-key'
    known = work / 'known-hosts'
    known.write_text(GITHUB_HOST_KEY + '\n')
    key.write_text(deploy_key.rstrip() + '\n')
    git_env = dict(env, GIT_SSH_COMMAND=(
        f'ssh -i {shlex.quote(str(key))} -o BatchMode=yes -o IdentitiesOnly=yes '
        '-o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o GlobalKnownHostsFile=/dev/null '
        f'-o UserKnownHostsFile={shlex.quote(str(known))}'
    ))
    source = work / 'source'
    try:
        git('Git clone over SSH', ['clone', '--single-branch', '--branch', 'main',
                                   'ssh://git@github.com/thedavidweng/RideWatch.git', str(source)], custom_env=git_env)
        git('main ancestry verification', ['merge-base', '--is-ancestor', sha, 'origin/main'], cwd=source)
        git('detached Git checkout', ['checkout', '--detach', sha], cwd=source)
    finally:
        key.unlink()
    shutil.rmtree(source / '.git')
    return source
