#!/usr/bin/env python3
"""Sign a reviewed private main commit and upload it only to Internal TestFlight."""
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

from source import SourceCheckoutError, checkout


TEAM = 'NCFNX3LJ83'
APP_ID = '6824194710'
APP = 'app.ridewatch.transit'
WIDGET = APP + '.widgets'
GROUP = 'group.' + APP
API = 'https://ridewatch-api.davidweng.workers.dev'
REALTIME = 'https://rt.ridewatch.blahaj.uk/realtime/snapshot.pb'
ASC_ORIGIN = 'https://api.appstoreconnect.apple.com'
PROFILES = {
    APP: ('RideWatch', 'IOS_APPSTORE_APP_PROFILE_BASE64'),
    WIDGET: ('RideWatchWidgets', 'IOS_APPSTORE_WIDGET_PROFILE_BASE64'),
}


def require(condition):
    if not condition:
        raise RuntimeError('Verification failed')


def pem_certificates(pem):
    return [base64.b64decode(b''.join(body.split()), validate=True) for body in
            re.findall(rb'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', pem, re.S)]


def next_build(builds, floor):
    numbers = [str(floor), *[b['attributes']['version'] for b in builds]]
    require(all(re.fullmatch(r'\d+(?:\.\d+){0,2}', v) for v in numbers))
    return str(max(int(v.split('.')[0]) for v in numbers) + 1)


def permissions_match(entitlements, bundle):
    return (entitlements.get('application-identifier') == f'{TEAM}.{bundle}'
            and GROUP in entitlements.get('com.apple.security.application-groups', ())
            and not entitlements.get('get-task-allow', False)
            and (bundle != APP or (entitlements.get('aps-environment') == 'production'
                 and 'Default' in entitlements.get('com.apple.developer.applesignin', ()))))


def validate_profile(profile, bundle, now):
    require(profile.get('TeamIdentifier') == [TEAM] and profile['ExpirationDate'] > now)
    require(re.fullmatch(r'[0-9a-fA-F-]{36}', profile['UUID']))
    e = profile['Entitlements']
    require(e.get('beta-reports-active') and not profile.get('ProvisionedDevices')
            and not profile.get('ProvisionsAllDevices') and permissions_match(e, bundle))
    return set(profile['DeveloperCertificates'])


class Connect:
    def __init__(self, run, openssl, key, key_id, issuer):
        self.run, self.openssl, self.key = run, openssl, key
        self.key_id, self.issuer = key_id, issuer

    def token(self):
        def encode(data):
            return base64.urlsafe_b64encode(data).rstrip(b'=')

        def part(data):
            return encode(json.dumps(data, separators=(',', ':')).encode())

        now = int(time.time())
        message = part({'alg': 'ES256', 'kid': self.key_id, 'typ': 'JWT'}) + b'.' + part({
            'iss': self.issuer, 'aud': 'appstoreconnect-v1', 'iat': now, 'exp': now + 600})
        der = self.run([self.openssl, 'dgst', '-sha256', '-sign', str(self.key)],
                       capture=True, input=message)
        require(der[0] == 0x30 and der[1] == len(der) - 2)
        offset, sig = 2, b''
        for _ in range(2):
            require(der[offset] == 2)
            length = der[offset + 1]
            sig += int.from_bytes(der[offset + 2:offset + 2 + length], 'big').to_bytes(32, 'big')
            offset += 2 + length
        require(offset == len(der))
        return (message + b'.' + encode(sig)).decode()

    def request(self, path, body=None):
        url = ASC_ORIGIN + path if path.startswith('/') else path
        require(url.startswith(ASC_ORIGIN + '/v1/'))
        request = Request(url, headers={'Authorization': 'Bearer ' + self.token(),
                                        'Content-Type': 'application/json'},
                          data=None if body is None else json.dumps(body).encode())
        with urlopen(request, timeout=45) as response:
            content = response.read()
        return json.loads(content) if content else {}

    def list(self, path):
        while path:
            result = self.request(path)
            yield from result['data']
            path = result.get('links', {}).get('next')

    def builds(self, build=None):
        path = f'/v1/builds?filter%5Bapp%5D={APP_ID}&limit=100'
        return self.list(path if build is None else path + f'&filter%5Bversion%5D={build}')

    def internal_group(self):
        groups = self.list(f'/v1/apps/{APP_ID}/betaGroups?limit=100')
        group, = [g for g in groups if g['attributes']['isInternalGroup']
                  and g['attributes']['name'] == 'Internal']
        return group['id']

    def add_internal(self, build_id, group_id):
        path = f'/v1/betaGroups/{group_id}/relationships/builds'
        if build_id not in {r['id'] for r in self.list(path + '?limit=100')}:
            self.request(path, {'data': [{'type': 'builds', 'id': build_id}]})
        require(build_id in {r['id'] for r in self.list(path + '?limit=100')})


def signing_p12(run, openssl, work, source_p12, env, password, original_password):
    pem = run([openssl, 'pkcs12', '-legacy', '-noenc', '-passin', 'env:P12_INPUT_PASSWORD'],
              capture=True, input=source_p12, custom_env=dict(env, P12_INPUT_PASSWORD=original_password))
    private_key, = re.findall(rb'-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----', pem, re.S)
    public_key = run([openssl, 'pkey', '-pubout'], capture=True, input=private_key + b'\n')
    certificates = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', pem, re.S)
    certificate, = [c for c in certificates
                    if run([openssl, 'x509', '-noout', '-pubkey'], capture=True, input=c + b'\n') == public_key]
    cert_path = work / 'distribution.pem'
    cert_path.write_bytes(certificate + b'\n')
    output = work / 'signing.p12'
    # Security.framework may not import a P12 using OpenSSL's default PBES2.
    run([openssl, 'pkcs12', '-export', '-in', str(cert_path), '-inkey', '/dev/stdin', '-out', str(output),
         '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1',
         '-passout', 'env:P12_IMPORT_PASSWORD'], input=private_key + b'\n',
        custom_env=dict(env, P12_IMPORT_PASSWORD=password))
    leaf, = pem_certificates(certificate)
    return output, leaf


def verify_product(run, app, profiles, version, build, google, scheme):
    app_ext, = (app / 'PlugIns').glob('*.appex')
    run(['codesign', '--verify', '--deep', '--strict', str(app)])
    for path, bundle in ((app, APP), (app_ext, WIDGET)):
        entitlements = plistlib.loads(run(['codesign', '-d', '--entitlements', ':-', str(path)], capture=True))
        require(permissions_match(entitlements, bundle))
        embedded = plistlib.loads(run(['security', 'cms', '-D', '-i', str(path / 'embedded.mobileprovision')], capture=True))
        require(embedded['UUID'] == profiles[bundle])
        info = plistlib.loads((path / 'Info.plist').read_bytes())
        require(info['CFBundleIdentifier'] == bundle and info['CFBundleShortVersionString'] == version
                and info['CFBundleVersion'] == build)
        if bundle == APP:
            require(info['RWAPIBaseURL'] == API and info['RWRealtimeSnapshotURL'] == REALTIME
                    and info['GIDClientID'] == google
                    and any(scheme in url['CFBundleURLSchemes'] for url in info['CFBundleURLTypes']))


def confirmed_build(asc, version, number):
    for build in asc.builds(number):
        if build['attributes']['processingState'] in ('INVALID', 'FAILED'):
            raise RuntimeError('App Store Connect rejected the build')
        if build['attributes']['processingState'] == 'VALID':
            train = asc.request(f"/v1/builds/{build['id']}/preReleaseVersion")['data']['attributes']
            require(train['version'] == version and train['platform'] == 'IOS')
            return build['id']
    return None


def main():
    os.umask(0o077)
    settings = os.environ
    sha = settings.get('SOURCE_SHA', '')
    if not re.fullmatch(r'[0-9a-f]{40}', sha):
        print('::error::A full source commit SHA is required.')
        return 1
    env = {key: settings[key] for key in ('HOME', 'USER', 'LOGNAME', 'PATH', 'SHELL', 'TMPDIR',
                                           'LANG', 'LC_ALL', 'DEVELOPER_DIR') if key in settings}
    phase, keychain, search_list = 'preflight', None, None
    installed = []
    with tempfile.TemporaryDirectory(prefix='ridewatch-testflight-') as directory:
        work = Path(directory)
        with (work / 'diagnostics.log').open('wb') as log:
            def run(args, *, cwd=None, capture=False, input=None, custom_env=None):
                r = subprocess.run(args, cwd=cwd, env=custom_env or env, input=input,
                                   stdout=subprocess.PIPE if capture else log, stderr=log)
                if r.returncode:
                    raise RuntimeError('Command failed')
                return r.stdout

            try:
                phase = 'private source checkout'
                source = checkout(work, sha, settings['SOURCE_DEPLOY_KEY'], env, run)
                phase = 'private iOS project configuration'
                ios = source / 'apps/ios'
                config = json.loads(run(['ruby', '-rpsych', '-rjson', '-e',
                                         'puts JSON.generate(Psych.safe_load(File.read(ARGV[0]), aliases: true))',
                                         str(ios / 'project.yml')], capture=True))
                base = config['settings']['base']
                version = base['MARKETING_VERSION']
                require(re.fullmatch(r'\d+\.\d+\.\d+', version) and base['DEVELOPMENT_TEAM'] == TEAM)

                phase = 'App Store Connect preflight'
                key_id = settings['ASC_API_KEY_ID'].strip()
                require(re.fullmatch(r'[A-Z0-9]{10}', key_id))
                key = work / f'AuthKey_{key_id}.p8'
                begin, end = '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----'
                body = settings['ASC_API_KEY_P8'].strip().replace('\\n', '\n')
                body = ''.join(body.removeprefix(begin).removesuffix(end).split())
                require(re.fullmatch(r'[A-Za-z0-9+/=]+', body))
                key.write_text(begin + '\n' + '\n'.join(body[i:i + 64] for i in range(0, len(body), 64)) + '\n' + end + '\n')
                openssl = str(Path(run(['brew', '--prefix', 'openssl@3'], capture=True).decode().strip()) / 'bin/openssl')
                asc = Connect(run, openssl, key, key_id, settings['ASC_API_ISSUER_ID'].strip())
                build = next_build(asc.builds(), base['CURRENT_PROJECT_VERSION'])
                internal_group = asc.internal_group()

                phase = 'temporary signing keychain setup'
                password = os.urandom(32).hex()
                search_list = shlex.split(run(['security', 'list-keychains', '-d', 'user'], capture=True).decode())
                keychain = str(work / 'signing.keychain-db')
                run(['security', 'create-keychain', '-p', password, keychain])
                run(['security', 'set-keychain-settings', '-lut', '3600', keychain])
                run(['security', 'unlock-keychain', '-p', password, keychain])
                phase = 'distribution PKCS#12 normalization'
                p12, distribution_cert = signing_p12(
                    run, openssl, work,
                    base64.b64decode(''.join(settings['IOS_CERTIFICATE_P12_BASE64'].split()), validate=True),
                    env, password, settings['IOS_CERTIFICATE_PASSWORD'])
                phase = 'macOS signing keychain import'
                run(['security', 'import', str(p12), '-f', 'pkcs12', '-k', keychain, '-P', password,
                     '-T', '/usr/bin/codesign', '-T', '/usr/bin/security'])
                p12.unlink()
                phase = 'distribution certificate and trust chain readback'
                imported = pem_certificates(run(['security', 'find-certificate', '-a', '-p', keychain], capture=True))
                require(distribution_cert in imported)
                wwdr = work / 'AppleWWDRCAG3.cer'
                run(['curl', '--fail', '--silent', '--show-error', '--max-time', '30',
                     'https://www.apple.com/certificateauthority/AppleWWDRCAG3.cer', '-o', str(wwdr)])
                chain = pem_certificates(run(['security', 'find-certificate', '-a', '-p'], capture=True))
                intermediate = wwdr.read_bytes()
                if intermediate not in imported and intermediate not in chain:
                    run(['security', 'import', str(wwdr), '-k', keychain])
                phase = 'Apple Distribution identity and App Store Connect certificate verification'
                run(['security', 'set-key-partition-list', '-S', 'apple-tool:,apple:,codesign:',
                     '-s', '-k', password, keychain])
                run(['security', 'list-keychains', '-d', 'user', '-s', keychain, *search_list])
                identities = run(['security', 'find-identity', '-p', 'codesigning', '-v', keychain], capture=True)
                identity, = re.findall(rb'([0-9A-F]{40}) "Apple Distribution: [^"]+\(' + TEAM.encode() + rb'\)"', identities)
                identity = identity.decode()
                certs = asc.list('/v1/certificates?limit=100')
                require(any(base64.b64decode(c['attributes']['certificateContent']) == distribution_cert for c in certs))

                profile_dir = Path.home() / 'Library/Developer/Xcode/UserData/Provisioning Profiles'
                profile_dir.mkdir(parents=True, exist_ok=True)
                profiles = {}
                now = datetime.now(timezone.utc).replace(tzinfo=None)
                for bundle, (target, secret) in PROFILES.items():
                    phase = f'{target} App Store profile validation and installation'
                    raw = base64.b64decode(''.join(settings[secret].split()), validate=True)
                    profile = plistlib.loads(run(['security', 'cms', '-D', '-i', '/dev/stdin'], capture=True, input=raw))
                    require(distribution_cert in validate_profile(profile, bundle, now))
                    uuid = profiles[bundle] = profile['UUID']
                    dest = profile_dir / f'{uuid}.mobileprovision'
                    require(not dest.exists())
                    dest.write_bytes(raw)
                    installed.append(dest)
                    release = config['targets'][target]['settings'].setdefault('configs', {}).setdefault('Release', {})
                    release.update(CODE_SIGN_STYLE='Manual', CODE_SIGN_IDENTITY=identity, PROVISIONING_PROFILE_SPECIFIER=uuid)
                print('Verified Apple Distribution identity and both App Store profiles.', flush=True)

                phase = 'signed Release archive'
                google = settings.get('GOOGLE_IOS_CLIENT_ID', '').strip()
                require(re.fullmatch(r'[a-zA-Z0-9-]+\.apps\.googleusercontent\.com', google))
                scheme = '.'.join(reversed(google.split('.')))
                spec = work / 'signing.json'
                spec.write_text(json.dumps(config))
                run(['xcodegen', 'generate', '--spec', str(spec), '--project-root', str(ios), '--project', str(ios)])
                archive = work / 'RideWatch.xcarchive'
                run(['xcodebuild', 'archive', '-project', 'RideWatch.xcodeproj', '-scheme', 'RideWatch',
                     '-configuration', 'Release', '-destination', 'generic/platform=iOS',
                     '-archivePath', str(archive), '-derivedDataPath', str(work / 'DerivedData'),
                     f'OTHER_CODE_SIGN_FLAGS=--keychain {keychain}', f'CURRENT_PROJECT_VERSION={build}',
                     f'RIDEWATCH_API_BASE_URL={API}', f'RIDEWATCH_REALTIME_SNAPSHOT_URL={REALTIME}',
                     f'GOOGLE_IOS_CLIENT_ID={google}', f'GOOGLE_IOS_URL_SCHEME={scheme}'], cwd=ios)
                verify_product(run, archive / 'Products/Applications/RideWatch.app', profiles, version, build, google, scheme)

                phase = 'App Store export and IPA verification'
                options = work / 'ExportOptions.plist'
                options.write_bytes(plistlib.dumps({'method': 'app-store-connect', 'destination': 'export',
                    'teamID': TEAM, 'signingStyle': 'manual', 'signingCertificate': identity,
                    'provisioningProfiles': profiles, 'manageAppVersionAndBuildNumber': False}))
                export = work / 'export'
                run(['xcodebuild', '-exportArchive', '-archivePath', str(archive), '-exportPath',
                     str(export), '-exportOptionsPlist', str(options)], cwd=ios)
                ipa, = export.glob('*.ipa')
                expanded = work / 'unpacked'
                run(['ditto', '-x', '-k', str(ipa), str(expanded)])
                verify_product(run, expanded / 'Payload/RideWatch.app', profiles, version, build, google, scheme)

                phase = 'upload to Apple'
                require(not list(asc.builds(build)))
                print(f'Sending verified version {version}, build {build} to Apple.', flush=True)
                run(['xcrun', 'altool', '--upload-app', '-f', str(ipa), '--type', 'ios',
                     '--apiKey', key_id, '--apiIssuer', asc.issuer, '--output-format', 'json'],
                    custom_env=dict(env, API_PRIVATE_KEYS_DIR=str(work)))
                print(f'Apple accepted upload of version {version}, build {build}.', flush=True)

                phase = 'ASC processing and Internal group assignment (check ASC before rerunning)'
                deadline = time.monotonic() + 15 * 60
                while time.monotonic() < deadline:
                    if build_id := confirmed_build(asc, version, build):
                        asc.add_internal(build_id, internal_group)
                        print(f'Version {version}, build {build}: VALID; verified Internal TestFlight group membership.')
                        return 0
                    time.sleep(30)
                raise RuntimeError('App Store Connect processing did not finish by the deadline')
            except SourceCheckoutError as error:
                print(f'::error::Private source checkout failed during {error}. No private logs or build artifacts were published.')
                return 1
            except Exception:
                print(f'::error::Private TestFlight workflow failed during {phase}. No private logs or build artifacts were published.')
                return 1
            finally:
                for path in installed:
                    path.unlink(missing_ok=True)
                if search_list is not None:
                    subprocess.run(['security', 'list-keychains', '-d', 'user', '-s', *search_list],
                                   env=env, stdout=log, stderr=log)
                if keychain:
                    subprocess.run(['security', 'delete-keychain', keychain], env=env, stdout=log, stderr=log)


if __name__ == '__main__':
    sys.exit(main())
