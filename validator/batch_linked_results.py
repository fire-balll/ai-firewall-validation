"""Join retained candidate identities, batch manifests and existing result rows.
Read-only analysis; never runs the lab or changes the team's final.py.
"""
from pathlib import Path
import argparse, json, csv, sys, subprocess, hashlib, collections, tempfile, tarfile, io, os
ap = argparse.ArgumentParser()
ap.add_argument('--repo', type=Path, required=True)
ap.add_argument('--out', type=Path, required=True)
a = ap.parse_args()
repo = a.repo.resolve()
out = a.out.resolve()
out.mkdir(parents=True, exist_ok=True)

def git(*args):
    r = subprocess.run(['git', '-c', 'core.autocrlf=false', '-C', str(repo), *args], capture_output=True, check=True)
    return r.stdout

def digest(raw):
    return hashlib.sha256(raw).hexdigest()
base = '8e5d380e4b57f7ce1b9984a9cc0a0fcbc6dbc70b'
archive = git('archive', base)
workspace = tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR'))
historical = Path(workspace.name)
with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
    tf.extractall(historical, filter='data')
sys.path.insert(0, str(historical))
from validator.offline_experiment import measure, review_workload
from eval.summary import match, summarize, SummaryError
static = measure(historical)
idx = {Path(r['path']).stem: r for r in static['records'] if r['kind'] == 'generated'}
if not len(idx) == 75:
    raise RuntimeError('Historical input consistency check failed')
raw = (historical / 'eval/results/results.csv').read_bytes()
rows = list(csv.DictReader(raw.decode('utf8').splitlines()))
inputs = [{'path': 'eval/results/results.csv', 'sha256': digest(raw)}]
joined = []
details = []
for bid in ['20261112-180000', '20261119-114413']:
    rel = f'eval/results/batch-{bid}.json'
    raw = (historical / rel).read_bytes()
    m = json.loads(raw)
    if not (m.get('finished') and (not m['dirty'])):
        raise RuntimeError('Historical input consistency check failed')
    if not len(m['runs']) == len({(r['scenario'], r['candidate'], r['rep']) for r in m['runs']}):
        raise RuntimeError('Historical input consistency check failed')
    inputs.append({'path': rel, 'sha256': digest(raw)})
    selected = [r for r in rows if r['batch_id'] == bid]
    if not all((r['commit'] == m['commit'] for r in selected)):
        raise RuntimeError('Historical input consistency check failed')
    pairs = match(m, bid, selected)
    if not all(('meta' in r for r, _ in pairs)):
        raise RuntimeError('Historical input consistency check failed')
    rounds = collections.defaultdict(list)
    for run, row in pairs:
        name = run['candidate']
        rec = idx[name]
        path = Path(rec['path']).as_posix()
        meta_path = str(Path(path).with_suffix('.meta.json')).replace('\\', '/')
        if not (run['scenario'] == rec['scenario'] and run['meta'] == rec['meta']):
            raise RuntimeError(name + ' metadata changed')
        historical_candidate = git('show', m['commit'] + ':' + path)
        historical_meta = git('show', m['commit'] + ':' + meta_path)
        if not historical_candidate == git('show', base + ':' + path):
            raise RuntimeError(name + ' committed candidate changed since batch')
        if not historical_meta == git('show', base + ':' + meta_path):
            raise RuntimeError(name + ' committed metadata changed since batch')
        if not json.loads(historical_candidate) == json.loads((historical / path).read_bytes()):
            raise RuntimeError(name + ' working JSON differs')
        if not json.loads(historical_meta) == json.loads((historical / meta_path).read_bytes()):
            raise RuntimeError(name + ' working metadata differs')
        expected_risk = rec['validation']['risk'] if rec['validation']['risk'] is not None else ''
        if not row is not None:
            raise RuntimeError(name + ' CSV row required for this completed-data analysis')
        if not (row['valid'] == str(rec['validation']['ok']) and row['risk'] == expected_risk):
            raise RuntimeError(name + ' static verdict differs')
        rounds[run['meta']['round']].append((run, row))
        details.append({'batch_id': bid, 'execution_commit': m['commit'], 'scenario': run['scenario'], 'candidate': name, 'round': run['meta']['round'], 'rep': run['rep'], 'status': run['status'], 'candidate_sha256': rec['sha256'], 'meta_sha256': rec['meta_sha256'], 'historical_candidate_git_blob_sha256': digest(historical_candidate), 'historical_meta_git_blob_sha256': digest(historical_meta), 'static_ok': rec['validation']['ok'], 'static_risk': rec['validation']['risk'], 'rules': rec['rule_count'], 'normal_pass_rate': row['normal_pass_rate'] if row else None, 'attack_block_rate': row['attack_block_rate'] if row else None})
    for round_, rr in sorted(rounds.items()):
        names = sorted({r['candidate'] for r, _ in rr})
        work = review_workload([idx[n] for n in names])[str(round_)]
        dyn = summarize(rr)
        row = {'batch_id': bid, 'execution_commit': m['commit'], 'round': round_, 'static_source_main': base, 'candidate_files': len(names), **{k: work[k] for k in ['B_files', 'C_files', 'B_rules', 'C_rules', 'rejected_files', 'rule_reduction_fraction']}, 'manifest_runs': len(rr)}
        row.update({s: dyn['status'].get(s, 0) for s in ['applied', 'rolled_back', 'rejected_validation', 'rejected_approval', 'aborted']})
        for k in ['normal_pass_rate', 'attack_block_rate', 'semantic_match', 'detect_s', 'mttr_s']:
            row[k + '_mean'] = dyn[k]['mean']
            row[k + '_n'] = dyn[k]['n']
        row['policy_diff_runs'] = dyn['policy_diff']
        joined.append(row)
if not (len(joined) == 4 and len(details) == 87):
    raise RuntimeError('Historical input consistency check failed')
if not sum((x['B_rules'] for x in joined if x['round'] == 2)) == 67:
    raise RuntimeError('Historical input consistency check failed')
if not sum((x['C_rules'] for x in joined if x['round'] == 2)) == 16:
    raise RuntimeError('Historical input consistency check failed')
m0 = json.loads((historical / 'eval/results/batch-20261112-180000.json').read_text(encoding='utf8'))
rr = [r for r in rows if r['batch_id'] == '20261112-180000']
for label_, bad in [('missing', rr[1:]), ('duplicate', rr + [rr[0]])]:
    try:
        match(m0, '20261112-180000', bad)
    except SummaryError:
        pass
    else:
        raise AssertionError('Expected fail-closed for ' + label_)
if not len({d['candidate'] for d in details}) == 75:
    raise RuntimeError('Historical input consistency check failed')
with (out / 'static-dynamic-by-batch.csv').open('w', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=list(joined[0]), lineterminator='\n')
    w.writeheader()
    w.writerows(joined)
result = {'scope': 'Retained manifest/CSV reanalysis; candidate and metadata bytes match historical execution commits. No new lab measurement or raw deploy/probe re-verification. Repeated candidates across batches remain separate.', 'base_main': base, 'analysis_tree_commit': git('rev-parse', 'HEAD').decode().strip(), 'inputs': inputs, 'candidate_file_count_global': 75, 'joined_manifest_runs': 87, 'groups': joined, 'detail': details, 'boundary_checks': ['missing CSV row rejected', 'duplicate CSV row rejected', 'historical candidate and metadata Git blob bytes match original main for all 87 runs; working JSON values match (CRLF checkout bytes separately hashed)', 'manifest/CSV commits and current static verdicts matched']}
(out / '대조결과.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf8')
lines = ['# 정적 검토량과 배치 결과 대조', '', '기존 배치 manifest·결과 CSV와 같은 후보 파일을 연결했습니다. 후보·메타데이터의 Git blob 바이트를 실행 당시 commit과 main 사이에서 대조하고, 분석에 사용한 작업 사본은 같은 JSON 값인지 확인했습니다. 검토량은 후보 파일별, 동적 결과는 실제 배치 실행별로 구분했습니다.', '', '| 배치 | 라운드 | 후보 파일 | 검토 룰 전체→고위험 | 적용 유지 | 롤백 | 승인 거부 | 검증 반려 |', '|---|---:|---:|---:|---:|---:|---:|---:|']
for r in joined:
    lines.append(f"| {r['batch_id']} | {r['round']} | {r['candidate_files']} | {r['B_rules']}→{r['C_rules']} | {r['applied']} | {r['rolled_back']} | {r['rejected_approval']} | {r['rejected_validation']} |")
lines += ['', '첫 배치의 AI 후보 66회는 1라운드 63개와 2라운드 3개입니다. 이후 배치 21회는 1라운드 12개와 2라운드 9개입니다. 같은 후보를 다시 실행한 경우 배치별로 구분했습니다.', '', '정적 검토 룰 수는 실제 사람 검토시간과 구분합니다. 정상 통과율·공격 차단율·복구 시간은 기존 CSV의 관측값을 재집계했습니다. v2 156회 실배치는 #95로 main에 반영됐습니다. 이 표는 역사 배치 87회로 범위를 유지하며 v2와 합산하지 않습니다. VM 원본 deploy/probe 출력의 독립 인계와 재검증은 별도입니다.']
(out / '정적동적_대조.md').write_text('\n'.join(lines) + '\n', encoding='utf8')
print(json.dumps({'groups': joined, 'runs': len(details), 'unique_candidates': 75, 'boundary_checks': result['boundary_checks']}, ensure_ascii=False, indent=2))
workspace.cleanup()
