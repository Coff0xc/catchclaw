// Verify only the local, synthetic accept workflow at two immutable revisions.
// Run with Node 24, Git, tar, Go and an already populated Go module cache.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync,
  rmdirSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const baseline = '85f9fe366f22396476b5e03c52798c58b811c067';
const candidate = process.argv[2];
if (process.argv.length !== 3 || !/^[0-9a-f]{40}$/.test(candidate) || candidate === baseline) {
  throw new Error('Usage: node scripts/verify-acceptance-compatibility.mjs LOCAL_CANDIDATE_COMMIT_SHA');
}
const root = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
const base = join(root, 'dist', 'platform-100', 'compat');
mkdirSync(base, { recursive: true });
assert.equal(realpathSync(base), base, 'the isolated output directory must not be redirected');
const run = mkdtempSync(join(base, 'matrix-'));
const keys = mkdtempSync(join(run, 'ephemeral-'));
const environment = {
  ...process.env, GIT_OPTIONAL_LOCKS:'0', GIT_NO_LAZY_FETCH:'1', GOWORK:'off',
  GOTOOLCHAIN:'local', GOPROXY:'off', GONOPROXY:'none', GOPRIVATE:'', CGO_ENABLED:'0',
  GOFLAGS:'', GOTELEMETRY:'off', TEMP:run, TMP:run, TMPDIR:run, GOTMPDIR:run,
};
const suffix = process.platform === 'win32' ? '.exe' : '';
const inputs = ['bom.cdx.json', 'overlay.yaml', 'policy-statistical.yaml', 'policy-strict.yaml'];
const cases = [
  ['statistical', 'accept', 'supported', 'satisfied'],
  ['benign', 'insufficient_evidence', 'supported', 'satisfied'],
  ['vulnerable', 'reject', 'supported', 'violated'],
  ['contradicted', 'hold', 'conflicted', 'violated'],
];
for (const [name] of cases) inputs.push('evidence/' + name + '.bundle.json');
const readerTest = join(root, 'scripts', 'acceptance-compatibility', 'contract_test.go');
const commands = [];
const matrix = [];
const fileDigest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const json = path => JSON.parse(readFileSync(path, 'utf8'));
const save = (path, obj) => writeFileSync(path, JSON.stringify(obj, null, 2) + '\n', {flag:'wx'});
function directory(parent, name) {
  const path = join(parent, name);
  mkdirSync(path);
  return path;
}
function execute(file, args, cwd, expected = 0, env = environment) {
  const r = spawnSync(file, args, {
    cwd, env, shell:false, windowsHide:true, encoding:'utf8', timeout:300000, maxBuffer:8 << 20,
  });
  if (r.error) throw r.error;
  assert.equal(r.status, expected, [basename(file), ...args.slice(0, 2), 'expected', expected,
    'received', r.status, r.signal || '', r.stderr, r.stdout].join(' ').slice(0, 4096));
  return r;
}
const acceptedSubcommands = new Set(['init','seal','run','keygen','sign','show','verify','gate','challenge']);
function accept(version, command, args, expected = 0) {
  assert.ok(acceptedSubcommands.has(command));
  const r = execute(version.cli, ['accept', command, ...args], run, expected);
  commands.push({version:version.name, command, exit:r.status});
  return r;
}
function build(name, commit) {
  const source = directory(run, name);
  const archive = join(source, 'source.tar');
  execute('git', ['archive', '--format=tar', '--output='+archive, commit, 'go', 'schemas', 'examples/acceptance'], root);
  execute('tar', ['-xf', archive], source);
  unlinkSync(archive);
  const cwd = join(source, 'go');
  const cli = join(source, 'catchclaw'+suffix);
  const checker = join(source, 'check-contracts'+suffix);
  const flags = ['-buildvcs=false', '-trimpath', '-mod=readonly'];
  execute('go', ['build', ...flags, '-o', cli, '.'], cwd);
  // A standalone test file links against this revision's own Go packages.
  // Neither checkout receives any source changes, additions or patches.
  execute('go', ['test', '-c', ...flags, '-o', checker, readerTest], cwd);
  const samples = join(source, 'examples', 'acceptance');
  const fixtures = Object.fromEntries(inputs.map(f => [f, fileDigest(join(samples, f))]));
  return {name, commit, source, cli, checker, samples, fixtures,
    pub:join(keys, name+'.pub'), priv:join(keys, name+'.key'),
    output:directory(source, 'published')};
}

function publish(writer) {
  const {samples,output,pub,priv} = writer;
  accept(writer, 'keygen', ['--private',priv,'--public',pub,'--principal','synthetic-'+writer.name]);
  for (const [name, outcome, evidence, security] of cases) {
    const policy = name === 'statistical' ? 'statistical' : 'strict';
    const files = join(output,name);
    const overlay = join(samples,'overlay.yaml');
    accept(writer,'init',['--bom',join(samples,'bom.cdx.json'),'--overlay',overlay,
      '--policy',join(samples,'policy-'+policy+'.yaml'),'--out',files+'.plan.json']);
    accept(writer,'seal',['--in',join(samples,'evidence',name+'.bundle.json'),'--out',files+'.sealed.json']);
    accept(writer,'run',['--plan',files+'.plan.json','--reports',files+'.sealed.json','--overlay',overlay,
      '--bundle-out',files+'.bundle.json','--out',files+'.profile.json'], outcome==='accept'?0:2);
    accept(writer,'sign',['--key',priv,files+'.profile.json']);
    const profile=json(files+'.profile.json');
    assert.equal(profile.decision.outcome,outcome);
    assert.equal(profile.receipts.length,1);
    assert.equal(profile.receipts[0].evidence,evidence);
    assert.equal(profile.receipts[0].security,security);
  }
  const vulnerable=join(output,'vulnerable');
  const claim=json(vulnerable+'.profile.json').receipts[0].claim_id;
  accept(writer,'challenge',['--profile',vulnerable+'.profile.json','--claim',claim,
    '--reports',vulnerable+'.bundle.json','--actor','compatibility-review','--sign-key',priv,
    '--out',join(output,'challenge.json')]);
  gate(writer,writer,join(output,'gate.json'));
  execute(writer.checker,['-test.run=^TestEmitWriterProjections$','-test.v'],output,0,{
    ...environment, COMPAT_WRITER:writer.source,
  });
  for (const [field,file,mutate] of [
    ['plan',vulnerable+'.plan.json',d=>{d.subject.version='unreviewed';}],
    ['profile',vulnerable+'.profile.json',d=>{d.receipts[0].evidence='unsupported';}],
    ['bundle',vulnerable+'.bundle.json',d=>{d.items[0].observation='changed';}],
    ['challenge',join(output,'challenge.json'),d=>{d.actor='changed';}],
  ]) {
    const d=json(file);
    mutate(d);
    save(join(output,'tampered-'+field+'.json'),d);
  }
}

function gate(reader,writer,out) {
  const root=writer.output;
  accept(reader,'gate',['--trust',writer.pub,'--baseline',join(root,'statistical.profile.json'),
    '--bundle',join(root,'vulnerable.bundle.json'),'--challenge',join(root,'challenge.json'),
    '--out',out,join(root,'vulnerable.profile.json')],2);
  const report=json(out);
  assert.equal(report.final_decision.outcome,'reject');
  assert.ok(report.drift?.length>0);
  assert.deepEqual(report.challenges,[json(join(root,'challenge.json'))]);
  return report;
}

// Only regeneration clocks and the newly wrapped bundle's identity may
// vary across a fresh run. Check the original profile byte fields separately.
function withoutClock(decision) {
  const {computed_at, ...facts} = decision;
  assert.ok(Number.isFinite(Date.parse(computed_at)));
  return facts;
}
function decisionFacts(p) {
  return {
    plan:p.plan_id, policy:p.policy_digest, subject:p.subject, claims:p.claims,
    coverage:p.coverage, decision:withoutClock(p.decision),
    receipts:p.receipts.map(({bundle_digest,evaluated_at,receipt_hash,...r})=>r),
  };
}
function compare(reader,writer,other) {
  const work=directory(run,reader.name+'-reads-'+writer.name);
  const dir=writer.output;
  for (const [name,outcome] of cases) {
    const f=join(dir,name);
    const profile=f+'.profile.json';
    const original=json(profile);
    const verification=JSON.parse(accept(reader,'verify',['--trust',writer.pub,profile]).stdout);
    assert.equal(verification.valid,true);
    assert.equal(verification.trusted,true);
    accept(reader,'verify',[f+'.bundle.json']);
    const shown=JSON.parse(accept(reader,'show',['--json',profile]).stdout);
    assert.deepEqual(shown,original);
    const replay=join(work,name+'.profile.json');
    accept(reader,'run',['--plan',f+'.plan.json','--overlay',join(writer.samples,'overlay.yaml'),
      '--reports',f+'.bundle.json','--bundle-out',join(work,name+'.bundle.json'),'--out',replay],outcome==='accept'?0:2);
    assert.deepEqual(decisionFacts(json(replay)),decisionFacts(original));
  }
  const original=json(join(dir,'gate.json'));
  const checked=gate(reader,writer,join(work,'gate.json'));
  delete checked.generated_at;
  delete original.generated_at;
  checked.final_decision=withoutClock(checked.final_decision);
  original.final_decision=withoutClock(original.final_decision);
  assert.deepEqual(checked,original);
  accept(reader,'gate',['--trust',writer.pub,'--out',join(work,'accepted-gate.json'),
    join(dir,'statistical.profile.json')]);
  assert.equal(json(join(work,'accepted-gate.json')).final_decision.outcome,'accept');
  const bad=what=>join(dir,'tampered-'+what+'.json');
  for (const [cmd,args,reason] of [
    ['run',['--plan',bad('plan'),'--reports',join(dir,'vulnerable.bundle.json')],/load plan/],
    ['show',[bad('profile')],/profile integrity/],
    ['verify',[bad('bundle')],/valid bundle|bundle integrity/],
    ['gate',['--trust',writer.pub,'--challenge',bad('challenge'),join(dir,'vulnerable.profile.json')],/invalid signature/],
  ]) assert.match(accept(reader,cmd,args,1).stderr,reason);
  const wrongKey=JSON.parse(accept(reader,'verify',['--trust',other.pub,join(dir,'statistical.profile.json')],2).stdout);
  assert.equal(wrongKey.trusted,false);
  execute(reader.checker,['-test.run=^TestPublishedCrossVersionContracts$','-test.v'],work,0,{
    ...environment, COMPAT_READER:reader.source, COMPAT_WRITER:writer.source,
  });
  const formats=json(join(work,'formats.json'));
  assert.equal(formats.length,9);
  assert.ok(formats.every(f=>f.accepted>0 && f.missing_rejected===f.accepted && f.invalid_rejected===f.accepted));
  assert.equal(formats.reduce((n,f)=>n+f.accepted,0),42);
  matrix.push({reader:reader.name,writer:writer.name,formats,
    originalProfiles:cases.length,recomputedProfiles:cases.length,negativeCommands:5,
    gateResults:['accept','reject'],driftFindings:checked.drift.length});
}

try {
  console.log('Isolated artifacts:',run);
  const go=execute('go',['version'],run).stdout.trim();
  const versions=[build('baseline',baseline),build('candidate',candidate)];
  assert.deepEqual(versions[0].fixtures,versions[1].fixtures,'public sample inputs differ between revisions');
  for (const version of versions) publish(version);
  for (const reader of versions) for (const writer of versions) {
    compare(reader,writer,versions.find(v=>v!==writer));
  }
  save(join(run,'matrix.json'),{
    go,node:process.version,fixtures:versions[0].fixtures,commands,matrix,
    versions:versions.map(v=>({name:v.name,commit:v.commit,sha256:fileDigest(v.cli)})),
  });
  console.log('Passed all four writer/reader pairs:',join(run,'matrix.json'));
} finally {
  // Only these four temporary files are ours. No recursive deletion.
  assert.equal(realpathSync(keys),keys);
  for (const name of ['baseline.key','baseline.pub','candidate.key','candidate.pub']) {
    const file=join(keys,name);
    if (!existsSync(file)) continue;
    assert.ok(lstatSync(file).isFile());
    unlinkSync(file);
  }
  rmdirSync(keys);
}
