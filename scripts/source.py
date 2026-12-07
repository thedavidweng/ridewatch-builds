"""Check out only a reviewed private main commit, without retaining Git credentials."""
import json
import shlex
import shutil


def checkout(work, sha, deploy_key, env, run):
    key = work / 'source-key'
    key.write_text(deploy_key.rstrip() + '\n')
    known = work / 'known-hosts'
    metadata = json.loads(run(['curl', '--fail', '--silent', '--show-error',
                               'https://api.github.com/meta'], capture=True))
    known.write_text(''.join('github.com ' + value + '\n' for value in metadata['ssh_keys']))
    git_env = dict(env, GIT_SSH_COMMAND=f'ssh -i {shlex.quote(str(key))} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={shlex.quote(str(known))}')
    source = work / 'source'
    try:
        run(['git', 'clone', '--single-branch', '--branch', 'main',
             'ssh://git@github.com/thedavidweng/RideWatch.git', str(source)], custom_env=git_env)
        run(['git', 'merge-base', '--is-ancestor', sha, 'origin/main'], cwd=source)
        run(['git', 'checkout', '--detach', sha], cwd=source)
    finally:
        key.unlink()
    shutil.rmtree(source / '.git')
    return source
