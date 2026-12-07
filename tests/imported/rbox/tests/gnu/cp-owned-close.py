#!/usr/bin/env python3
"""Compare reported errors and ownership release for cp's data descriptors."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
from pathlib import Path


def main():
    spec = importlib.util.spec_from_file_location('cp_owned_stat', Path(__file__).with_name('cp-owned-stat.py'))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    cases = 0
    for existing in [False, True]:
        for options in [[], ['-p'], ['--attributes-only']]:
            def run(command, injection=None):
                return helper.run(command, options, existing, False, injection, target_calls={'close'})
            baseline, expected_targets = run([helper.ORACLE])
            actual, actual_targets = run([helper.RBOX, 'cp'])
            assert baseline == actual, (options, existing, baseline, actual)
            assert baseline[0] == 0
            assert [target[0] for target in expected_targets] == [target[0] for target in actual_targets]
            assert expected_targets
            cases += 1
            for expected_target, actual_target in zip(expected_targets, actual_targets):
                for error in ['EIO', 'EINTR', 'EBADF', 'ENOSPC']:
                    want, _ = run([helper.ORACLE], f'close:error={error}:when={expected_target[2]}')
                    got, _ = run([helper.RBOX, 'cp'], f'close:error={error}:when={actual_target[2]}')
                    assert want == got, (options, existing, expected_target[0], error, want, got)
                    assert want[0] == 1 and want[3] == baseline[3]
                    # Explicit close consumes ownership even after failure;
                    # neither implementation retries or closes that fd twice.
                    assert [event[1] for event in want[4] if event[0] == 'close'] == [
                        target[0] for target in expected_targets]
                    cases += 1
    print(f'GNU cp owned close: {cases} exact status/output/descriptor-state comparisons pass')


if __name__ == '__main__':
    main()
