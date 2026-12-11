"""SAUD Strategic Engine S3 — Star Memory + experiment engine. Python 3.10+, stdlib only.
No network. Never executes fixes itself. Writes a file only with --history PATH.

Run:  python SAUD_Strategic_Engine_S3.py --demo
      python SAUD_Strategic_Engine_S3.py --self-test

KEPT (the good parts):
  - Stars = facts, hypotheses and fixes; lines between them must carry a reason.
  - Brightness = proof: facts need evidence; only proven stars pass the spark on.
  - Dead stars: a fix that fails 3 times is dead and can't be proposed again,
    even reworded with different case/spacing/punctuation.
  - Layer lock: 3 failed fixes in one layer (e.g. physics) lock that layer for the
    problem; the AI must look in another layer until new evidence arrives there.
  - Smart experiment: pick the test that rules out the most open hypotheses per cost.
  - Fix vs bypass: hiding the bug can pass a test but never marks the problem solved.
  - Verification: several runs per side, median must improve, runs must not overlap.
    Run count and threshold are engine settings, not per-call arguments.
  - Approval tied to the fix's exact content; editing the fix voids the approval.
  - Metric: experiments used per problem (goal: fewer experiments to the truth).

REMOVED (the noise):
  - Letter/number star levels (the language model already handles letters and words).
  - "Used more = brighter" (would make repeated wrong fixes the brightest stars).
  - Hand-typed weighted scores (unmeasured weights); ranking is by information/cost.

Known limits: names (approver) are plain text; hypotheses and fixes still come from
the AI or from you; the engine forces them to be different and tested, not clever.
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from math import isfinite
from statistics import median
import argparse
import hashlib
import json
import os
import tempfile
import unittest

KINDS = ('fact', 'hypothesis', 'fix')
SPREADS = ('proven', 'supported', 'passed')        # only these pass the spark on


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and isfinite(v)


def _norm(text):
    return ' '.join(''.join(ch if ch.isalnum() else ' ' for ch in text.lower()).split())


def fp(text):
    return hashlib.sha256(_norm(text).encode('utf-8')).hexdigest()[:16]


def _need(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{name} is required')
    return value.strip()


@dataclass
class Star:
    id: str
    kind: str
    text: str
    layer: str
    problem: str = ''
    status: str = 'open'      # fact: proven | hypothesis: open/supported/disproven | fix: open/passed/failed/dead
    fix_type: str = ''        # 'fix' or 'bypass'
    requires_approval: bool = False
    failures: int = 0
    evidence: list = field(default_factory=list)
    created: str = field(default_factory=_now)


@dataclass
class Engine:
    history_path: str | None = None
    max_failures: int = 3
    min_runs: int = 3
    min_improvement_pct: float = 5
    hops: int = 2
    decay: float = 0.5
    stars: dict = field(default_factory=dict)
    links: list = field(default_factory=list)
    problems: dict = field(default_factory=dict)
    layer_fails: dict = field(default_factory=dict)   # "problem|layer" -> count
    approvals: dict = field(default_factory=dict)     # fix id -> {content_fp, by, at}

    def __post_init__(self):
        if self.history_path and os.path.exists(self.history_path):
            with open(self.history_path, encoding='utf-8') as f:
                d = json.load(f)
            self.stars = {k: Star(**v) for k, v in d['stars'].items()}
            for key in ('links', 'problems', 'layer_fails', 'approvals'):
                setattr(self, key, d[key])

    def _save(self):
        if not self.history_path:
            return
        d = {'stars': {k: asdict(s) for k, s in self.stars.items()}, 'links': self.links,
             'problems': self.problems, 'layer_fails': self.layer_fails, 'approvals': self.approvals}
        folder = os.path.dirname(os.path.abspath(self.history_path))
        fd, tmp = tempfile.mkstemp(dir=folder, suffix='.tmp')
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.history_path)

    def _add(self, **kw):
        star = Star(id=f"{kw['kind'][0]}{len(self.stars) + 1}", **kw)
        self.stars[star.id] = star
        self._save()
        return star.id

    def _problem(self, name):
        if name not in self.problems:
            raise ValueError(f'Unknown problem: {name}')
        return self.problems[name]

    # ------------------------------------------------------------ building the sky
    def open_problem(self, name, description):
        name = _need(name, 'problem name')
        self.problems[name] = {'description': description, 'solved': False,
                               'solved_by': None, 'experiments': 0}
        self._save()
        return name

    def add_fact(self, text, layer, evidence):
        """A fact is born bright: it must come with evidence (log line, measurement...)."""
        layer = _need(layer, 'layer')
        sid = self._add(kind='fact', text=_need(text, 'text'), layer=layer,
                        status='proven', evidence=[_need(evidence, 'evidence')])
        for key in self.layer_fails:              # new evidence in a layer unlocks it
            if key.endswith('|' + layer):
                self.layer_fails[key] = 0
        self._save()
        return sid

    def link(self, a, b, relation, reason):
        if a not in self.stars or b not in self.stars:
            raise ValueError('Both stars must exist')
        self.links.append({'a': a, 'b': b, 'relation': _need(relation, 'relation'),
                           'reason': _need(reason, 'reason')})
        self._save()

    def is_locked(self, problem, layer):
        return self.layer_fails.get(f'{problem}|{layer}', 0) >= self.max_failures

    def _check_layer(self, problem, layer):
        self._problem(problem)
        if self.is_locked(problem, layer):
            raise ValueError(f"Layer '{layer}' is locked for this problem after "
                             f"{self.max_failures} failed fixes: look in another layer "
                             f"or add new evidence in '{layer}'")

    def add_hypothesis(self, problem, text, layer):
        self._check_layer(problem, layer)
        f = fp(text)
        for s in self.stars.values():
            if s.kind == 'hypothesis' and s.problem == problem and fp(s.text) == f:
                if s.status == 'disproven':
                    raise ValueError(f'Already disproven: {s.id}')
                return s.id
        return self._add(kind='hypothesis', text=_need(text, 'text'), layer=layer, problem=problem)

    def propose_fix(self, problem, text, layer, fix_type='fix', requires_approval=False):
        if fix_type not in ('fix', 'bypass'):
            raise ValueError("fix_type must be 'fix' or 'bypass'")
        self._check_layer(problem, layer)
        f = fp(text)
        for s in self.stars.values():
            if s.kind == 'fix' and s.problem == problem and fp(s.text) == f:
                if s.status == 'dead':
                    raise ValueError(f'Dead star {s.id}: failed {s.failures} times, do not repeat')
                return s.id
        return self._add(kind='fix', text=_need(text, 'text'), layer=layer, problem=problem,
                         fix_type=fix_type, requires_approval=requires_approval)

    # ------------------------------------------------------------ experiments
    def choose_experiment(self, problem, options):
        """options: [{'name', 'cost' (>0), 'rules_out': [hypothesis ids]}].
        Returns the option that can rule out the most OPEN hypotheses per unit cost."""
        self._problem(problem)
        best, best_score = None, 0
        for o in options:
            if not _num(o['cost']) or o['cost'] <= 0:
                raise ValueError('cost must be a positive number')
            useful = [h for h in o['rules_out'] if h in self.stars
                      and self.stars[h].problem == problem and self.stars[h].status == 'open']
            score = len(useful) / o['cost']
            if score > best_score or (score == best_score and best and o['cost'] < best['cost']):
                best, best_score = dict(o, useful=useful, score=round(score, 3)), score
        return best

    def record_experiment(self, problem, name, results, evidence):
        """results: {hypothesis id: 'disproven' | 'supported'}"""
        p = self._problem(problem)
        _need(evidence, 'evidence')
        for hid, outcome in results.items():
            s = self.stars[hid]
            if s.kind != 'hypothesis' or outcome not in ('disproven', 'supported'):
                raise ValueError(f'Bad result for {hid}')
            s.status = outcome
            s.evidence.append(f'{name}: {evidence}')
        p['experiments'] += 1
        self._save()

    # ------------------------------------------------------------ approval & verification
    def _content(self, s):
        return fp(f'{s.text}|{s.layer}|{s.fix_type}')

    def approve(self, fix_id, by):
        s = self.stars[fix_id]
        self.approvals[fix_id] = {'content_fp': self._content(s), 'by': _need(by, 'approver'), 'at': _now()}
        self._save()

    def is_approved(self, fix_id):
        a = self.approvals.get(fix_id)
        return bool(a) and a['content_fp'] == self._content(self.stars[fix_id])

    def verify_fix(self, fix_id, baseline_runs, candidate_runs, *, checks, higher_is_better=True):
        s = self.stars[fix_id]
        p = self._problem(s.problem)
        if s.kind != 'fix' or s.status == 'dead':
            raise ValueError('Not a live fix')
        if s.requires_approval and not self.is_approved(fix_id):
            raise ValueError('Human approval required (or fix changed after approval)')
        b, c = list(baseline_runs), list(candidate_runs)
        if len(b) < self.min_runs or len(c) < self.min_runs:
            raise ValueError(f'At least {self.min_runs} runs per side are required')
        if not all(_num(v) and v >= 0 for v in b + c):
            raise ValueError('Runs must be finite, nonnegative numbers')
        if not checks or not all(type(v) is bool for v in checks.values()):
            raise ValueError('Named boolean regression checks are required')
        bm, cm = median(b), median(c)
        if bm <= 0:
            raise ValueError('Baseline median must be positive')
        delta = (cm - bm) / bm * 100 * (1 if higher_is_better else -1)
        separated = min(c) > max(b) if higher_is_better else max(c) < min(b)
        failed = [k for k, ok in checks.items() if not ok]
        passed = delta >= self.min_improvement_pct and separated and not failed
        p['experiments'] += 1

        if passed:
            s.status = 'passed'
            if s.fix_type == 'fix':
                p['solved'], p['solved_by'] = True, fix_id
                note = 'SOLVED'
            else:
                note = 'Bypass works, but the problem is NOT solved'
        else:
            s.failures += 1
            s.status = 'dead' if s.failures >= self.max_failures else 'failed'
            key = f'{s.problem}|{s.layer}'
            self.layer_fails[key] = self.layer_fails.get(key, 0) + 1
            note = (f'FAILED (improvement={round(delta, 2) + 0.0}%, beyond_noise={separated}, '
                    f'failed_checks={failed})')
        s.evidence.append(f'verify: baseline={bm} candidate={cm} -> {note}')
        self._save()
        return {'fix': fix_id, 'passed': passed, 'note': note, 'status': s.status,
                'improvement_pct': round(delta, 2)}

    # ------------------------------------------------------------ the spark
    def spark(self, start_ids):
        """Light the given stars; energy halves each hop. Only proven/supported/passed
        stars pass it on. Dead/failed/disproven stars light up as WARNINGS but stop it."""
        energy = {sid: 1.0 for sid in start_ids if sid in self.stars}
        frontier = list(energy)
        for _ in range(self.hops):
            nxt = []
            for sid in frontier:
                if sid not in start_ids and self.stars[sid].status not in SPREADS:
                    continue
                for l in self.links:
                    other = l['b'] if l['a'] == sid else l['a'] if l['b'] == sid else None
                    if other is None:
                        continue
                    e = energy[sid] * self.decay
                    if e > energy.get(other, 0):
                        energy[other] = e
                        nxt.append(other)
            frontier = nxt
        out = [(sid, round(e, 3), self.stars[sid].status, self.stars[sid].text) for sid, e in energy.items()]
        return sorted(out, key=lambda r: (-r[1], r[0]))

    def report(self, problem):
        p = self._problem(problem)
        mine = [s for s in self.stars.values() if s.problem == problem]
        return {'problem': problem, 'solved': p['solved'], 'solved_by': p['solved_by'],
                'experiments_used': p['experiments'],
                'dead_fixes': [s.id for s in mine if s.status == 'dead'],
                'open_hypotheses': [s.id for s in mine if s.kind == 'hypothesis' and s.status == 'open'],
                'locked_layers': [k.split('|', 1)[1] for k, v in self.layer_fails.items()
                                  if k.startswith(problem + '|') and v >= self.max_failures]}


# ================================================================== tests
CHK = {'save': True, 'audio': True}
BAD, GOOD = [10, 11, 10], [2, 1, 2]           # e.g. frames with water above the ship (lower is better)
LOW = dict(higher_is_better=False)


def fresh():
    e = Engine()
    e.open_problem('water', 'Water renders above the ship')
    return e


class Tests(unittest.TestCase):
    def test_fact_needs_evidence(self):
        with self.assertRaises(ValueError):
            fresh().add_fact('Water appears after stage load', 'render', '')

    def test_link_needs_reason(self):
        e = fresh()
        a = e.add_fact('A', 'render', 'log 1'); b = e.add_fact('B', 'render', 'log 2')
        with self.assertRaises(ValueError):
            e.link(a, b, 'causes', ' ')

    def test_dead_star_cannot_return_reworded(self):
        e = fresh()
        f = e.propose_fix('water', 'Raise buoyancy constant', 'physics')
        for _ in range(3):
            e.verify_fix(f, BAD, BAD, checks=CHK, **LOW)
        self.assertEqual(e.stars[f].status, 'dead')
        e.layer_fails.clear()                 # isolate this test from the layer lock
        with self.assertRaises(ValueError):
            e.propose_fix('water', '  RAISE buoyancy-constant! ', 'physics')

    def test_layer_lock_and_unlock(self):
        e = fresh()
        for t in ('fix gravity', 'fix density', 'fix buoyancy'):
            e.verify_fix(e.propose_fix('water', t, 'physics'), BAD, BAD, checks=CHK, **LOW)
        self.assertTrue(e.is_locked('water', 'physics'))
        with self.assertRaises(ValueError):
            e.add_hypothesis('water', 'Physics step order is wrong', 'physics')
        e.add_hypothesis('water', 'Depth test is reversed', 'render')     # other layer: allowed
        e.add_fact('Physics timer runs at half speed', 'physics', 'trace 7')  # new evidence
        self.assertFalse(e.is_locked('water', 'physics'))

    def test_bypass_never_solves(self):
        e = fresh()
        f = e.propose_fix('water', 'Hide the water mesh', 'render', fix_type='bypass')
        r = e.verify_fix(f, BAD, GOOD, checks=CHK, **LOW)
        self.assertTrue(r['passed'])
        self.assertFalse(e.problems['water']['solved'])

    def test_real_fix_solves_and_counts(self):
        e = fresh()
        f = e.propose_fix('water', 'Restore depth compare mode', 'render')
        e.verify_fix(f, BAD, GOOD, checks=CHK, **LOW)
        rep = e.report('water')
        self.assertTrue(rep['solved'])
        self.assertEqual(rep['experiments_used'], 1)

    def test_noise_rejected(self):
        e = fresh()
        f = e.propose_fix('water', 'x', 'render')
        self.assertFalse(e.verify_fix(f, [100, 98, 103], [105, 99, 104], checks=CHK)['passed'])

    def test_run_count_is_engine_setting(self):
        e = fresh()
        f = e.propose_fix('water', 'x', 'render')
        with self.assertRaises(ValueError):
            e.verify_fix(f, [10], [1], checks=CHK, **LOW)
        with self.assertRaises(TypeError):
            e.verify_fix(f, [10], [1], checks=CHK, min_runs=1)

    def test_bool_rejected(self):
        e = fresh()
        f = e.propose_fix('water', 'x', 'render')
        with self.assertRaises(ValueError):
            e.verify_fix(f, [True, 1, 1], [2, 2, 2], checks=CHK)

    def test_approval_voided_by_edit(self):
        e = fresh()
        f = e.propose_fix('water', 'Patch SPU job', 'spu', requires_approval=True)
        with self.assertRaises(ValueError):
            e.verify_fix(f, BAD, GOOD, checks=CHK, **LOW)
        e.approve(f, 'Saud')
        self.assertTrue(e.is_approved(f))
        e.stars[f].text = 'Patch SPU job AND disable physics'
        self.assertFalse(e.is_approved(f))

    def test_choose_experiment(self):
        e = fresh()
        h1 = e.add_hypothesis('water', 'Depth test reversed', 'render')
        h2 = e.add_hypothesis('water', 'Wrong draw order', 'render')
        h3 = e.add_hypothesis('water', 'SPU writes bad Y', 'spu')
        e.record_experiment('water', 'old', {h3: 'disproven'}, 'trace 3')
        best = e.choose_experiment('water', [
            {'name': 'expensive', 'cost': 4, 'rules_out': [h1, h2, h3]},
            {'name': 'cheap', 'cost': 1, 'rules_out': [h1, h2]},
            {'name': 'useless', 'cost': 1, 'rules_out': [h3]}])   # h3 already disproven
        self.assertEqual(best['name'], 'cheap')

    def test_spark(self):
        e = fresh()
        a = e.add_fact('Water appears after stage load', 'render', 'log 12')
        b = e.add_fact('Stage load resets depth state', 'render', 'trace 4')
        h = e.add_hypothesis('water', 'Depth state not restored', 'render')
        d = e.propose_fix('water', 'Raise buoyancy', 'physics')
        for _ in range(3):
            e.verify_fix(d, BAD, BAD, checks=CHK, **LOW)
        x = e.add_hypothesis('water', 'Unrelated idea', 'render')
        e.link(a, b, 'precedes', 'same frame in trace 4')
        e.link(b, h, 'suggests', 'reset found, restore not found')
        e.link(a, d, 'tried_for', 'attempts 1-3')
        e.link(d, x, 'related', 'test')
        lit = {sid: (en, st) for sid, en, st, _ in e.spark([a])}
        self.assertEqual(lit[b][0], 0.5)
        self.assertEqual(lit[h][0], 0.25)
        self.assertEqual(lit[d][1], 'dead')       # shown as a warning
        self.assertNotIn(x, lit)                 # dead star stopped the spark

    def test_persistence(self):
        path = os.path.join(tempfile.mkdtemp(), 'sky.json')
        e = Engine(history_path=path)
        e.open_problem('water', 'd')
        f = e.propose_fix('water', 'Raise buoyancy', 'physics')
        for _ in range(3):
            e.verify_fix(f, BAD, BAD, checks=CHK, **LOW)
        e2 = Engine(history_path=path)
        self.assertEqual(e2.stars[f].status, 'dead')
        self.assertTrue(e2.is_locked('water', 'physics'))


# ================================================================== demo
def demo(path=None):
    e = Engine(history_path=path)
    e.open_problem('water', 'Ratchet & Clank: water renders above the ship')
    print('1) Three physics fixes fail:')
    for t in ('Raise buoyancy', 'Fix gravity', 'Clamp density'):
        print('  ', t, '->', e.verify_fix(e.propose_fix('water', t, 'physics'),
                                          BAD, BAD, checks=CHK, **LOW)['note'])
    print('2) A 4th physics idea:')
    try:
        e.propose_fix('water', 'Tune physics substeps', 'physics')
    except ValueError as err:
        print('   REJECTED:', err)
    print('3) Change the question: hypotheses in other layers')
    h1 = e.add_hypothesis('water', 'Depth test reversed after stage load', 'render')
    h2 = e.add_hypothesis('water', 'Draw order wrong', 'render')
    h3 = e.add_hypothesis('water', 'SPU writes wrong water height', 'spu')
    best = e.choose_experiment('water', [
        {'name': 'Dump one frame with depth buffer', 'cost': 1, 'rules_out': [h1, h2]},
        {'name': 'Log SPU water height', 'cost': 2, 'rules_out': [h3]},
        {'name': 'Full rebuild with debug symbols', 'cost': 5, 'rules_out': [h1, h2, h3]}])
    print('   Best next test:', best['name'], '(rules out', best['useful'], ')')
    e.record_experiment('water', best['name'], {h1: 'supported', h2: 'disproven'}, 'frame 1520 depth dump')
    print('4) Bypass attempt:')
    print('  ', e.verify_fix(e.propose_fix('water', 'Hide water mesh', 'render', 'bypass'),
                             BAD, GOOD, checks=CHK, **LOW)['note'])
    print('5) Real fix:')
    print('  ', e.verify_fix(e.propose_fix('water', 'Restore depth compare after stage load', 'render'),
                             BAD, GOOD, checks=CHK, **LOW)['note'])
    print('6) Report:', e.report('water'))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--demo', action='store_true')
    ap.add_argument('--history', metavar='PATH', help='JSON file to keep the sky between runs')
    a = ap.parse_args()
    if a.self_test:
        unittest.main(argv=['self-test'], verbosity=2)
    elif a.demo:
        demo(a.history)
    else:
        ap.print_help()
