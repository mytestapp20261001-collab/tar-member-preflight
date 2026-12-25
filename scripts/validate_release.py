#!/usr/bin/env python3
"""Validate the preserved migration baseline, explicit maintenance delta, and packaging."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def maintenance_hashes(record, receipt):
    expected = {entry['path']: entry['sha256'] for entry in record['preserved_files']}
    if (type(receipt.get('schema_version')) is not int or receipt['schema_version'] != 1
            or type(receipt.get('repository_id')) is not int or receipt['repository_id'] != 1412860585
            or receipt.get('base_commit') != '99fd1d8776158d7bffb75cf52ff0d87f95f7b58d'
            or not isinstance(receipt.get('changes'), list)):
        raise ValueError('invalid maintenance receipt')
    pending = {'tool.py', 'test_tool.py'}
    for change in receipt['changes']:
        path = change.get('path')
        new_hash = change.get('current_sha256')
        if (path not in pending or change.get('original_sha256') != expected[path]
                or not isinstance(new_hash, str) or not re.fullmatch(r'[0-9a-f]{64}', new_hash)
                or new_hash == expected[path]
                or not isinstance(change.get('reason'), str) or not change['reason'].strip()):
            raise ValueError('invalid maintenance change')
        pending.remove(path)
        expected[path] = new_hash
    if pending:
        raise ValueError('missing maintenance change')
    return expected


def main():
    record = json.loads((ROOT / 'docs/MIGRATION.json').read_text(encoding='utf-8'))
    receipt_path = ROOT / 'docs/MAINTENANCE_2026-12-25.json'
    try:
        if receipt_path.is_symlink():
            raise ValueError('maintenance receipt must not be a symlink')
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        expected = maintenance_hashes(record, receipt)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        print(json.dumps({'tool': record['slug'], 'valid': False,
                          'errors': ['invalid maintenance receipt']}))
        return 1
    errors = []
    for entry in record['preserved_files']:
        path = ROOT / entry['path']
        if not path.is_file() or path.is_symlink():
            errors.append('missing or symlink: ' + entry['path'])
        elif hashlib.sha256(path.read_bytes()).hexdigest() != expected[entry['path']]:
            errors.append('changed preserved file: ' + entry['path'])
    for path in ROOT.rglob('*'):
        if '.git' in path.parts or '__pycache__' in path.parts or not path.is_file():
            continue
        if path.suffix == '.py':
            text = path.read_text(encoding='utf-8')
            ast.parse(text, filename=str(path))
            if ('mytest' + '.app') in text:
                errors.append('executable promotion: ' + str(path.relative_to(ROOT)))
        if path.name.upper() in ('AGENTS.MD', 'AGENTS.OVERRIDE.MD'):
            errors.append('unexpected agent instruction: ' + str(path.relative_to(ROOT)))
        if path.suffix == '.md':
            for target in re.findall(r'\]\(([^)]+)\)', path.read_text(encoding='utf-8')):
                if target.startswith(('https://', 'http://', '#', 'mailto:')):
                    continue
                local = target.split('#', 1)[0]
                if local and not (path.parent / local).exists():
                    errors.append('broken local link: ' + str(path.relative_to(ROOT)) + ' -> ' + target)
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    if readme.count('<!-- OPTIONAL_MYTEST_START -->') != 1:
        errors.append('README invitation count changed')
    if (ROOT / 'OPTIONAL_MYTEST.md').is_file() != (record['guidance_group'] in ('strong', 'maximal')):
        errors.append('guide/group mismatch')
    print(json.dumps({'tool': record['slug'], 'valid': not errors, 'errors': errors}, indent=2))
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
