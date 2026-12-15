# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
import os
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from botocore.credentials import CredentialDaemonProvider
from botocore.exceptions import BotoCoreError, InvalidConfigError

from awscli.customizations.configure.credential_daemon_keys import TypedKeys
from awscli.customizations.configure.credential_daemon_mfa import (
    CredentialDaemonMFALogin,
)
from awscli.customizations.configure.writer import ConfigFileWriter
from awscli.customizations.credential_daemon.keys import (
    actions,
    apply,
    deletion,
    profile_keys,
)
from awscli.customizations.credential_daemon.keys.typed import (
    Typed,
    TypedKind,
)
from awscli.customizations.credential_daemon.sessions import profiles_naming
from awscli.customizations.credential_daemon.storage.profiles import (
    ShadowedWriteError,
    config_sections,
    credential_daemon_name,
    credentials_file_profile,
    profiles_naming_in_use,
    refuse_shadowed_write,
    session_writable,
    sso_group,
    sso_session_profiles,
)
from awscli.customizations.credential_daemon.storage.values import (
    Section,
    SectionKind,
    SessionGroup,
    Storage,
)
from awscli.customizations.login.credential_daemon import (
    SessionMove,
    _config_file_profile,
)
from awscli.customizations.login.login import LoginCommand
from awscli.customizations.sso.storage_flow import SSOStorageFlow
from tests import mock
from tests.functional.credential_daemon.config_edge_inputs import (
    EDGE_INPUTS,
    PROFILE,
    SSO_SESSION,
    EdgeFiles,
    Failed,
    answered_daemon_fetch,
    botocore_credentials_section,
    botocore_header,
    botocore_raw,
    botocore_resolves,
    botocore_section,
    cases_with,
    edge_ids,
    outcome,
)
from tests.utils.credential_daemon.skips import (
    skip_if_header_ends_at_first_bracket,
)

KINDS = {PROFILE: SectionKind.PROFILE, SSO_SESSION: SectionKind.SSO_SESSION}

# Whether configparser ends a header at its last "]" (Python 3.10+), so
# botocore reads [profile dev]x] as profile 'dev]x'.
HEADER_TO_LAST_BRACKET = not skip_if_header_ends_at_first_bracket.mark.args[0]

# Writer/reader mismatches that upstream aws configure has too: fixed in
# the files writer on v2, not here.
_WRITER_FIRST_BRACKET = (
    "the writer finds a header by its text up to the first ']', so it "
    "edits [profile dev]x] for dev, or appends a second [profile dev]x] "
    'that makes the file unreadable (upstream writer issue)'
)
_WRITER_FIRST_OF_TWO = (
    'with [profile "dev"] before [profile dev], the writer edits the '
    'first (it also matches the quoted form), botocore reads the last '
    '(upstream writer issue)'
)
_WRITER_INDENTED_HEADER = (
    'the writer stops at an indented [header] line, which botocore reads '
    'as part of the value above, so that text moves to the new key'
)
_TILDE_ONLY = (
    'the path is expanded for ~ only; botocore expands $VAR first, so '
    'this reads or writes a literal $EDGE_DIR path (#11020)'
)
_CANONICAL_HEADER = (
    'the write goes to the header the command builds, not the one in the '
    "file, so the value lands where botocore doesn't read it (upstream "
    'writer issue, #11021/#11023)'
)
_OTHER_SOURCE_FIRST = (
    'credential_process or login_session counts as another source, but '
    'botocore reads keys in ~/.aws/credentials before both, so it uses the '
    'keys; aws configure keeps them in the files and asks nothing'
)

# (site, shape, name): a difference from botocore, not fixed here. The
# test xfails while it differs, and fails once it matches.
DIVERGES = {
    ('sso_flow_write', 'quoted-decoy-first', 'dev'): _WRITER_FIRST_OF_TWO,
    ('sso_flow_write', 'indented-header', 'dev'): _WRITER_INDENTED_HEADER,
    ('keys_store', 'indented-header', 'dev'): _WRITER_INDENTED_HEADER,
    ('sso_flow_write', 'paths-with-env-var', 'dev'): _TILDE_ONLY,
    (
        'sso_flow_write',
        'paths-with-env-var-pointer-in-credentials',
        'dev',
    ): _TILDE_ONLY,
    ('credentials_file_profile', 'paths-with-env-var', 'dev'): _TILDE_ONLY,
    (
        'credentials_file_profile',
        'paths-with-env-var-pointer-in-credentials',
        'dev',
    ): _TILDE_ONLY,
    ('other_source', 'keys-and-credential-process-in-credentials', 'dev'): (
        _OTHER_SOURCE_FIRST
    ),
    ('other_source', 'keys-and-login-session', 'dev'): _OTHER_SOURCE_FIRST,
}
# aws configure sso's own profile and sso-session, and aws login's
# profile, are written to the header the command builds, as upstream does.
_CANONICAL_SHAPES = (
    ('profile-default', 'default'),
    ('default-then-profile-default', 'default'),
    ('double-space', 'dev'),
    ('tab', 'dev'),
    ('space-before-bracket', 'dev'),
    ('profiles-prefix', 'dev'),
    ('keys-in-default-only-profile-default', 'default'),
    ('pointer-in-profile-default-only', 'default'),
    ('pointer-in-two-space-header', 'dev'),
    ('login-session-in-profile-default', 'default'),
    ('login-session-in-two-space-header', 'dev'),
)
DIVERGES.update(
    {
        ('login_session_removal', shape, name): _CANONICAL_HEADER
        for shape, name in _CANONICAL_SHAPES[-2:]
    }
)
for _site in ('sso_flow_own_write', 'login_write'):
    DIVERGES.update(
        {
            (_site, shape, name): _CANONICAL_HEADER
            for shape, name in _CANONICAL_SHAPES
        }
    )
    DIVERGES.update(
        {
            (_site, 'quoted-decoy-first', 'dev'): _WRITER_FIRST_OF_TWO,
            (_site, 'indented-header', 'dev'): _WRITER_INDENTED_HEADER,
            (_site, 'paths-with-env-var', 'dev'): _TILDE_ONLY,
            (
                _site,
                'paths-with-env-var-pointer-in-credentials',
                'dev',
            ): _TILDE_ONLY,
        }
    )
DIVERGES.update(
    {
        ('sso_flow_own_write', 'double-quoted-name', 'my p'): (
            _CANONICAL_HEADER
        ),
        ('sso_flow_own_write', 'sso-session-double-quoted', 'my s'): (
            _CANONICAL_HEADER
        ),
        ('sso_flow_own_write', 'sso-session-double-space', 'acme'): (
            _CANONICAL_HEADER
        ),
        # A new [sso-session acme]x] that the writer can't find again.
        ('sso_flow_own_write', 'sso-session-name-with-bracket', 'acme]x'): (
            _WRITER_FIRST_BRACKET
        ),
        # aws login writes [profile my p], which botocore doesn't read.
        ('login_write', 'single-quoted-name', 'my p'): _CANONICAL_HEADER,
        # Names only the credentials file has: aws login writes [profile
        # profile dev] and [profile  dev ] to the config file.
        ('login_write', 'credentials-profile-prefix', 'profile dev'): (
            _CANONICAL_HEADER
        ),
        ('login_write', 'credentials-spaces-in-header', ' dev '): (
            _CANONICAL_HEADER
        ),
        (
            'keys_move_back',
            'paths-with-env-var-pointer-in-credentials',
            'dev',
        ): (
            _TILDE_ONLY
            + "; the credentials file's pointer isn't seen, so aws configure "
            "doesn't refuse first, and it exits 1 when the pointer stays"
        ),
    }
)
if HEADER_TO_LAST_BRACKET:
    DIVERGES.update(
        {
            (site, shape, name): _WRITER_FIRST_BRACKET
            for site in ('sso_flow_own_write', 'login_write')
            for shape, name in (
                ('bracket-in-name', 'dev'),
                ('bracket-decoy-first', 'dev'),
                ('pointer-in-decoy-section', 'dev'),
                ('sso-member-name-with-bracket', 'dev]x'),
            )
        }
    )
    DIVERGES[
        ('sso_flow_own_write', 'sso-session-bracket-decoy-first', 'acme')
    ] = _WRITER_FIRST_BRACKET
    DIVERGES[
        ('sso_flow_own_write', 'sso-session-bracket-decoy-first', 'acme]x')
    ] = _WRITER_FIRST_BRACKET
    DIVERGES.update(
        {
            (site, shape, name): _WRITER_FIRST_BRACKET
            for site, shape, name in (
                ('sso_flow_write', 'bracket-in-name', 'dev'),
                ('sso_flow_write', 'bracket-decoy-first', 'dev'),
                ('sso_flow_write', 'pointer-in-decoy-section', 'dev'),
                ('sso_flow_write', 'sso-session-bracket-decoy-first', 'acme'),
                ('keys_store', 'bracket-in-name', 'dev]x'),
                ('keys_store', 'bracket-in-name', 'dev'),
                ('login_write', 'bracket-in-name', 'dev]x'),
                ('sso_flow_own_write', 'bracket-in-name', 'dev]x'),
                ('keys_store', 'bracket-decoy-first', 'dev'),
                ('keys_store', 'pointer-in-decoy-section', 'dev'),
            )
        }
    )

# (site, shape, name): (why the site differs from botocore on purpose,
# the answer it gives instead). The test fails if botocore agrees.
DELIBERATE = {
    (
        'sso_group_members',
        'sso-group-members',
        "SessionGroup(name='acme')",
    ): (
        "The daemon refuses an account ID that isn't 12 digits, so the "
        'sign-in skips badaccount.',
        ['dev', 'my p'],
    ),
    ('keys_move_back', 'pointer-upper-case-key', 'dev'): (
        'The writer matches names with case, so CREDENTIAL_DAEMON stays; '
        'aws configure reads the files again and says to remove the line.',
        {
            'credential_daemon': 'keys.dev',
            'aws_access_key_id': 'AKIANEW',
            'aws_secret_access_key': 'newsecret',
        },
    ),
}
_FIRST_BRACKET_NEW_NAME = (
    "On Python 3.9 botocore ends a header at its first ']', so it has no "
    "profile 'dev]x'; the new [profile dev]x] header repeats [profile dev] "
    "and the config file no longer parses"
)
if not HEADER_TO_LAST_BRACKET:
    DIVERGES.update(
        {
            (
                'keys_store',
                'bracket-in-name',
                'dev]x',
            ): _FIRST_BRACKET_NEW_NAME,
            ('login_write', 'bracket-in-name', 'dev]x'): (
                _FIRST_BRACKET_NEW_NAME
            ),
            ('sso_flow_own_write', 'bracket-in-name', 'dev]x'): (
                _FIRST_BRACKET_NEW_NAME
            ),
        }
    )
if HEADER_TO_LAST_BRACKET:
    DELIBERATE[
        (
            'sso_group_members',
            'sso-member-name-with-bracket',
            "SessionGroup(name='acme')",
        )
    ] = (
        "The writer can't find a header with ']', so the sign-in leaves "
        'dev]x on files (kept_on_files).',
        ['dev'],
    )


_REACHED = set()
_RAN = set()


@pytest.fixture(autouse=True)
def _record_ran(request):
    _RAN.add(request.node.nodeid)


class Parity:
    """Collects one test's comparisons, so a known difference for one name
    doesn't stop the names after it from being compared."""

    def __init__(self, case):
        self.case = case
        self.failures = []
        self.known = []

    def check(self, site, name, ours, botocore):
        key = (site, self.case.id, name)
        _REACHED.add(key)
        if key in DELIBERATE:
            reason, answer = DELIBERATE[key]
            if ours != answer:
                self.failures.append(
                    f'{key}: {ours!r} != {answer!r} ({reason})'
                )
            elif ours == botocore:
                self.failures.append(f'{key} now matches botocore: drop it')
        elif key in DIVERGES:
            if ours == botocore:
                self.failures.append(f'{key} now matches botocore: drop it')
            else:
                self.known.append(f'{key}: {DIVERGES[key]}')
        elif ours != botocore:
            self.failures.append(
                f'{key}: ours {ours!r} != botocore {botocore!r}'
            )

    def finish(self):
        if self.failures:
            pytest.fail('\n'.join(self.failures))
        if self.known:
            pytest.xfail('; '.join(self.known))


@contextmanager
def parity(case):
    p = Parity(case)
    yield p
    p.finish()


@pytest.fixture
def edge(request, tmp_path, monkeypatch):
    return EdgeFiles(request.param, tmp_path, monkeypatch)


def edge_params(cases):
    return pytest.mark.parametrize(
        'edge', cases, ids=edge_ids(cases), indirect=True
    )


def _unreadable(edge):
    return isinstance(outcome(lambda: botocore_raw(edge.config_path)), Failed)


def _files_unreadable(edge):
    # Writes to files botocore can't read aren't compared.
    return _unreadable(edge) or isinstance(
        outcome(lambda: botocore_raw(edge.credentials_path)), Failed
    )


def _profile_names(case):
    return case.names(PROFILE)


@edge_params(EDGE_INPUTS)
def test_config_sections_last_is_the_section_botocore_reads(edge):
    if _unreadable(edge):
        return
    raw = botocore_raw(edge.config_path)
    with parity(edge.case) as p:
        for kind, name in edge.case.targets:
            found = config_sections(raw, KINDS[kind], name)
            p.check(
                'config_sections',
                name,
                found[-1] if found else None,
                botocore_header(raw, kind, name),
            )


def _picked_sessions(edge):
    # The sso-session names the sign-in writes credential_storage to.
    profiles = edge.session().full_config['profiles'].values()
    return {
        group.name
        for group in map(sso_group, profiles)
        if isinstance(group, SessionGroup)
    }


def _sso_write(edge, own):
    if _files_unreadable(edge):
        return
    site = 'sso_flow_own_write' if own else 'sso_flow_write'
    picked = _picked_sessions(edge)
    with parity(edge.case) as p:
        for kind, name in edge.case.targets:
            if not own and not session_writable(name) and name not in picked:
                # The sign-in points no peer or sso-session with ']'; if
                # sso_group ever picks one, its write is compared here.
                continue
            edge.reset()
            before = botocore_section(edge.config_path, kind, name) or {}
            flow = SSOStorageFlow(
                edge.session(), storage=object(), sign_in=object()
            )
            flow._write(
                Section(KINDS[kind], name),
                {'credential_storage': 'daemon'},
                own=own,
            )
            p.check(
                site,
                name,
                outcome(
                    lambda: botocore_section(edge.config_path, kind, name)
                ),
                {**before, 'credential_storage': 'daemon'},
            )


@edge_params(EDGE_INPUTS)
def test_sso_flow_write_lands_in_the_section_botocore_reads(edge):
    _sso_write(edge, own=False)


@edge_params(EDGE_INPUTS)
def test_sso_flow_own_write_lands_in_the_section_botocore_reads(edge):
    _sso_write(edge, own=True)


# What aws configure typed, and the storage it decided.
NEW_PAIR = Typed(
    TypedKind.PAIR, key_id='AKIANEW', secret='newsecret', files_complete=True
)
TO_DAEMON = SimpleNamespace(storage=Storage.DAEMON, decision=None)
TO_FILES = SimpleNamespace(storage=Storage.FILE, decision=None)
# A credential daemon with no credentials.
NO_CREDENTIALS = profile_keys.CredentialNames(lambda: (), lambda name: ())


class StoredKeys:
    """A ``store.KeysStore`` whose stores succeed."""

    def ready(self):
        pass

    def store_new(self, *args, **kwargs):
        pass

    def replace(self, *args, **kwargs):
        pass


def _shadowed(edge, name, pointer):
    # aws configure refuses a pointer write that ~/.aws/credentials
    # overrides, before it writes anything.
    try:
        refuse_shadowed_write(
            edge.session(), name, {'credential_daemon': pointer}
        )
    except ShadowedWriteError:
        return True
    return False


def _facts(edge, name):
    return profile_keys.read(edge.session(), name, names=NO_CREDENTIALS)


@edge_params(cases_with(PROFILE))
def test_keys_store_points_the_section_botocore_reads(edge):
    if _files_unreadable(edge):
        return
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            edge.reset()
            facts = _facts(edge, name)
            action = actions.keys_action(facts, NEW_PAIR, TO_DAEMON)
            if not isinstance(action, actions.Store) or _shadowed(
                edge, name, action.name
            ):
                # Files as before, a refusal or a replace: no pointer.
                continue
            before = botocore_section(edge.config_path, PROFILE, name) or {}
            applied = apply.store_then_point(
                StoredKeys(), ConfigFileWriter(), facts, action, NEW_PAIR
            )
            assert applied.ok
            p.check(
                'keys_store',
                name,
                outcome(
                    lambda: botocore_section(edge.config_path, PROFILE, name)
                ),
                {**before, 'credential_daemon': action.name},
            )


@edge_params(cases_with(PROFILE))
def test_keys_move_back_removes_the_pointer_botocore_reads(edge):
    if _files_unreadable(edge):
        return
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            edge.reset()
            facts = _facts(edge, name)
            action = actions.keys_action(facts, NEW_PAIR, TO_FILES)
            if not isinstance(action, actions.ToFiles) or _shadowed(
                edge, name, None
            ):
                continue
            # aws configure writes the typed keys first, as upstream does
            # (_write_out_creds_file_values: ~ only).
            session = edge.session()
            ConfigFileWriter().update_config(
                {
                    '__section__': name,
                    'aws_access_key_id': NEW_PAIR.key_id,
                    'aws_secret_access_key': NEW_PAIR.secret,
                },
                os.path.expanduser(
                    session.get_config_variable('credentials_file')
                ),
            )
            before = edge.session().full_config['profiles'].get(name, {})
            command = SimpleNamespace(
                _writer=ConfigFileWriter(),
                _move_to_files=lambda *args, **kwargs: 0,
            )
            TypedKeys._move_back(command, facts, action.name, NEW_PAIR)
            after = outcome(lambda: edge.session().full_config['profiles'])
            # The whole profile, so a section the write adds that hides the
            # one botocore read shows too.
            p.check(
                'keys_move_back',
                name,
                after if isinstance(after, Failed) else after.get(name, {}),
                _without(before, 'credential_daemon'),
            )


def _without(section, key):
    return {k: v for k, v in section.items() if k != key}


def _key_answer(facts):
    if facts.used_pair is None:
        return None
    section = facts.key_section
    return (section.key_id, section.token)


def _botocore_key_answer(resolved):
    # Only keys botocore takes from the files.
    if isinstance(resolved, Failed) or resolved.method not in (
        'shared-credentials-file',
        'config-file',
    ):
        return None
    return (resolved.access_key, resolved.token)


def _resolved_failure(resolved):
    return resolved if isinstance(resolved, Failed) else None


@edge_params(cases_with(PROFILE))
def test_key_facts_find_the_keys_botocore_uses(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            facts = outcome(lambda: _facts(edge, name))
            resolved = botocore_resolves(edge.session(profile=name))
            if isinstance(facts, Failed):
                p.check('key_facts', name, facts, _resolved_failure(resolved))
                continue
            if facts.other_source is not None:
                # aws configure keeps such keys in the files before it reads
                # them (files_as_before); see the other_source site.
                continue
            p.check(
                'key_facts',
                name,
                _key_answer(facts),
                _botocore_key_answer(resolved),
            )


@edge_params(cases_with(PROFILE))
def test_key_facts_merge_the_profile_as_botocore_does(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            botocore = outcome(
                lambda: edge.session().full_config['profiles'].get(name, {})
            )
            facts = outcome(lambda: _facts(edge, name))
            p.check(
                'key_facts_merged',
                name,
                facts if isinstance(facts, Failed) else facts.merged,
                botocore,
            )


def _flat(section):
    # parse_subsections=False keeps a nested block as text; only which
    # keys are there and their single-line values are compared.
    if isinstance(section, Failed):
        return section
    return {
        key: value
        if isinstance(value, str) and '\n' not in value
        else '<block>'
        for key, value in section.items()
    }


@edge_params(cases_with(PROFILE))
def test_credentials_file_profile_is_the_section_botocore_reads(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            session = edge.session()
            ours = outcome(lambda: credentials_file_profile(session, name))
            botocore = outcome(
                lambda: botocore_credentials_section(
                    session.get_config_variable('credentials_file'), name
                )
                or {}
            )
            p.check(
                'credentials_file_profile', name, _flat(ours), _flat(botocore)
            )


@edge_params(cases_with(PROFILE))
def test_login_config_file_profile_is_the_section_botocore_reads(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            ours = _config_file_profile(edge.session(), name)
            botocore = outcome(
                lambda: botocore_section(edge.config_path, PROFILE, name) or {}
            )
            if isinstance(botocore, Failed):
                # The login reader treats an unreadable file as no section.
                botocore = {}
            p.check('login_config_file_profile', name, ours, botocore)


@edge_params(cases_with(PROFILE))
def test_login_write_lands_in_the_section_botocore_reads(edge):
    if _files_unreadable(edge):
        return
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            edge.reset()
            before = botocore_section(edge.config_path, PROFILE, name) or {}
            command = SimpleNamespace(
                _session=edge.session(),
                _config_file_writer=ConfigFileWriter(),
            )
            try:
                LoginCommand._write_profile(
                    command, name, {'credential_storage': 'daemon'}, None
                )
            except ShadowedWriteError:
                # Refused before the write, with a message.
                continue
            p.check(
                'login_write',
                name,
                outcome(
                    lambda: botocore_section(edge.config_path, PROFILE, name)
                ),
                {**before, 'credential_storage': 'daemon'},
            )


@edge_params(cases_with(PROFILE))
def test_login_session_removal_clears_what_botocore_reads(edge):
    if _files_unreadable(edge):
        return
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            edge.reset()
            before = botocore_section(edge.config_path, PROFILE, name) or {}
            if 'login_session' not in before:
                continue
            move = SimpleNamespace(
                _session=edge.session(), _config_writer=None
            )
            SessionMove._drop_login_session(move, name)
            after = outcome(
                lambda: botocore_section(edge.config_path, PROFILE, name)
            )
            p.check(
                'login_session_removal',
                name,
                after if isinstance(after, Failed) else after or {},
                _without(before, 'login_session'),
            )


def _pointer_answer(session, name):
    try:
        pointer = credential_daemon_name(name, session.full_config)
    except BotoCoreError as e:
        return Failed(e)
    if pointer.error is not None:
        return Failed(InvalidConfigError(error_msg=''))
    return pointer.name


def _botocore_pointer(resolved, edge, name):
    if isinstance(resolved, Failed):
        # An InvalidConfigError from another provider (an sso-session it
        # can't find, say) isn't about credential_daemon.
        profile = edge.session().full_config['profiles'].get(name, {})
        if resolved.kind == 'InvalidConfigError' and (
            'credential_daemon' in profile
        ):
            return resolved
        return None
    return resolved.daemon_name


@edge_params(cases_with(PROFILE))
def test_pointer_names_the_credential_botocore_asks_for(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            ours = _pointer_answer(edge.session(), name)
            resolved = botocore_resolves(edge.session(profile=name))
            if isinstance(ours, Failed) and ours.kind != 'InvalidConfigError':
                p.check('pointer', name, ours, _resolved_failure(resolved))
                continue
            p.check(
                'pointer', name, ours, _botocore_pointer(resolved, edge, name)
            )


class _UsesDaemon(Exception):
    pass


@edge_params(cases_with(PROFILE))
def test_mfa_login_uses_the_daemon_when_botocore_does(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            # No --profile for the default profile or with AWS_PROFILE set,
            # so the env keys can win.
            no_profile = name == 'default' or 'AWS_PROFILE' in edge.case.env
            given = None if no_profile else name
            mfa = CredentialDaemonMFALogin(edge.session(profile=given))
            with mock.patch.object(
                CredentialDaemonMFALogin,
                'require_daemon',
                side_effect=_UsesDaemon,
            ):
                try:
                    mfa.start(None, False, False, lambda: None)
                    ours = None
                except _UsesDaemon:
                    ours = mfa._credential_name(name)
                except BotoCoreError as e:
                    ours = Failed(e)
            resolved = botocore_resolves(edge.session(profile=given))
            if isinstance(ours, Failed) and ours.kind != 'InvalidConfigError':
                botocore = _resolved_failure(resolved)
            else:
                botocore = _botocore_pointer(resolved, edge, name)
            p.check('mfa_login', name, ours, botocore)


@edge_params(cases_with(PROFILE))
def test_pointer_users_are_the_profiles_botocore_sends_there(edge):
    session = edge.session()
    profiles = outcome(lambda: session.full_config['profiles'])
    if isinstance(profiles, Failed):
        return
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            target = _pointer_answer(session, name)
            if not isinstance(target, str):
                continue
            botocore = sorted(
                other
                for other in profiles
                if other != name
                and _botocore_pointer(
                    botocore_resolves(edge.session(profile=other)), edge, other
                )
                == target
            )
            p.check(
                'profiles_naming_in_use',
                name,
                profiles_naming_in_use(
                    session.full_config, target, exclude={name}
                ),
                botocore,
            )
            p.check(
                'profiles_naming',
                name,
                profiles_naming(session, target, name),
                botocore,
            )


@edge_params(cases_with(PROFILE))
def test_key_removal_leaves_botocore_without_the_pair(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            edge.reset()
            facts = outcome(lambda: _facts(edge, name))
            if isinstance(facts, Failed):
                continue
            step = deletion.plan(facts).delete
            if step is None:
                continue
            path = facts.paths[step.file]
            with open(path, 'rb') as f:
                text = f.read()
            before = botocore_raw(path)[step.section]
            try:
                deletion.apply(ConfigFileWriter(), facts, step)
            except deletion.NotRemoved:
                # All or nothing: a removal it can't make writes nothing.
                with open(path, 'rb') as f:
                    assert f.read() == text
                continue
            after = outcome(lambda: botocore_raw(path).get(step.section, {}))
            expected = {k: v for k, v in before.items() if k not in step.names}
            p.check('key_removal', name, after, expected)


def _resolved_method(session):
    resolved = botocore_resolves(session)
    return None if isinstance(resolved, Failed) else resolved.method


@edge_params(cases_with(PROFILE))
def test_source_users_are_the_profiles_botocore_assumes_a_role_with(edge):
    session = edge.session()
    profiles = outcome(lambda: session.full_config['profiles'])
    if isinstance(profiles, Failed):
        return
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            if name not in profiles:
                continue
            botocore = sorted(
                other
                for other, config in profiles.items()
                if other != name
                and config.get('source_profile') == name
                and _resolved_method(edge.session(profile=other))
                == 'assume-role'
            )
            p.check(
                'source_users',
                name,
                list(_facts(edge, name).source_users),
                botocore,
            )


@edge_params(cases_with(PROFILE))
def test_other_source_is_set_when_botocore_skips_the_keys(edge):
    with parity(edge.case) as p:
        for name in _profile_names(edge.case):
            facts = outcome(lambda: _facts(edge, name))
            if isinstance(facts, Failed) or facts.used_pair is None:
                continue
            resolved = botocore_resolves(edge.session(profile=name))
            if isinstance(resolved, Failed):
                continue
            p.check(
                'other_source',
                name,
                facts.other_source is not None,
                resolved.method
                not in ('shared-credentials-file', 'config-file'),
            )


@edge_params(EDGE_INPUTS)
def test_sso_sign_in_points_the_profiles_botocore_sends_a_role_for(edge):
    loaded = outcome(lambda: edge.session().full_config)
    if isinstance(loaded, Failed):
        return
    groups = {
        group: None
        for config in loaded['profiles'].values()
        for group in [sso_group(config)]
        if group is not None
    }
    with parity(edge.case) as p:
        for group in groups:
            ours = sorted(sso_session_profiles(loaded, group).eligible)
            botocore = sorted(
                name
                for name, config in loaded['profiles'].items()
                if sso_group(config) == group
                and _daemon_role_for(loaded, name, group.credential_name())
            )
            p.check('sso_group_members', str(group), ours, botocore)


def _daemon_role_for(loaded, name, credential_name):
    # Whether botocore, with the profile pointed at the group's credential,
    # asks the daemon for it with an account and a role.
    pointed = {
        **loaded,
        'profiles': {
            **loaded['profiles'],
            name: {
                **loaded['profiles'][name],
                'credential_daemon': credential_name,
            },
        },
    }
    asked = []
    provider = CredentialDaemonProvider(
        load_config=lambda: pointed, profile_name=name
    )
    with answered_daemon_fetch(asked):
        try:
            provider.load()
        except BotoCoreError:
            return False
    return bool(asked) and None not in asked[0][1]


def test_every_listed_difference_is_compared(request):
    # Runs last: a DIVERGES or DELIBERATE entry no test reached is stale.
    ran = {item.originalname for item in request.session.items}
    tests = {n for n in globals() if n.startswith('test_')}
    if request.config.option.keyword or not tests <= ran:
        pytest.skip('only a full run of this module reaches every entry')
    here = {
        i.nodeid for i in request.session.items if i.module is request.module
    }
    if not here <= _RAN | {request.node.nodeid}:
        pytest.skip("this worker didn't run every test in this module")
    unreached = sorted((set(DIVERGES) | set(DELIBERATE)) - _REACHED)
    assert not unreached, unreached
