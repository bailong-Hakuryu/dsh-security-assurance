import { execFile } from 'node:child_process'
import { access, mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const execute = promisify(execFile)
const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const controlPlaneRoot = resolve(projectRoot, '..', 'DSH Engineering Control Plane')
const temporaryRoot = await mkdtemp(join(tmpdir(), 'dsh-security-assurance-pack-'))
const artifactRoot = join(temporaryRoot, 'artifacts')
const consumerRoot = join(temporaryRoot, 'consumer')
const npmCache = join(temporaryRoot, 'npm-cache')
const repositoryRoot = join(temporaryRoot, 'repository')
const failedRepositoryRoot = join(temporaryRoot, 'failed-repository')
const indeterminateRepositoryRoot = join(temporaryRoot, 'indeterminate-repository')
const securityHome = join(temporaryRoot, 'dsh-home')

function executeNpm(args, options) {
  if (process.platform === 'win32') {
    const npmCli = join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')
    return execute(process.execPath, [npmCli, ...args], options)
  }
  return execute('npm', args, options)
}

function parseTrailingJsonArray(output, label) {
  for (let index = output.lastIndexOf('['); index >= 0; index = output.lastIndexOf('[', index - 1)) {
    try {
      const value = JSON.parse(output.slice(index).trim())
      if (Array.isArray(value)) return value
    } catch {
      // npm lifecycle output may precede the final --json payload.
    }
  }
  throw new Error(`${label} did not emit a trailing JSON array`)
}

async function createFixtureRepository(root, manifest, commitMessage) {
  await mkdir(root)
  await writeFile(join(root, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
  await writeFile(join(root, 'index.js'), 'export const answer = 42\n', 'utf8')
  await execute('git', ['init', '-b', 'main'], { cwd: root, windowsHide: true })
  await execute('git', ['config', 'user.email', 'fixture@example.invalid'], {
    cwd: root,
    windowsHide: true,
  })
  await execute('git', ['config', 'user.name', 'Fixture'], {
    cwd: root,
    windowsHide: true,
  })
  await execute('git', ['add', '.'], { cwd: root, windowsHide: true })
  await execute('git', ['commit', '-m', commitMessage], { cwd: root, windowsHide: true })
}

try {
  await mkdir(artifactRoot)
  await mkdir(consumerRoot)
  await createFixtureRepository(repositoryRoot, {
    name: 'dsh-packed-integration-fixture',
    version: '1.0.0',
    type: 'module',
  }, 'packed integration baseline')
  await createFixtureRepository(failedRepositoryRoot, {
    name: 'dsh-packed-failed-fixture',
    version: '1.0.0',
    type: 'module',
    scripts: { postinstall: 'node setup.js' },
  }, 'packed failed baseline')
  await createFixtureRepository(indeterminateRepositoryRoot, {
    name: 'dsh-packed-indeterminate-fixture',
    version: '1.0.0',
    type: 'module',
    scripts: { postinstall: 42 },
  }, 'packed indeterminate baseline')

  const suppliedSecurityTarball = process.env.DSH_SECURITY_PACKED_ARTIFACT
  const tarball = suppliedSecurityTarball
    ? resolve(suppliedSecurityTarball)
    : await (async () => {
        const packed = await executeNpm([
          '--cache', npmCache,
          'pack',
          '--json',
          '--pack-destination', artifactRoot,
        ], {
          cwd: projectRoot,
          windowsHide: true,
        })
        const manifest = parseTrailingJsonArray(packed.stdout, 'Security npm pack')
        const filename = manifest[0]?.filename
        if (typeof filename !== 'string') {
          throw new Error('npm pack did not report an artifact filename')
        }
        return join(artifactRoot, filename)
      })()
  await access(tarball)
  const filename = basename(tarball)

  const suppliedControlPlaneTarball = process.env.DSH_CONTROL_PLANE_PACKED_ARTIFACT
  const controlPlaneTarball = suppliedControlPlaneTarball
    ? resolve(suppliedControlPlaneTarball)
    : await (async () => {
        const packedControlPlane = await executeNpm([
          '--cache', npmCache,
          'pack',
          '--json',
          '--pack-destination', artifactRoot,
        ], {
          cwd: controlPlaneRoot,
          windowsHide: true,
        })
        const controlPlaneManifest = parseTrailingJsonArray(
          packedControlPlane.stdout,
          'Control Plane npm pack',
        )
        const controlPlaneFilename = controlPlaneManifest[0]?.filename
        if (typeof controlPlaneFilename !== 'string') {
          throw new Error('Control Plane npm pack did not report an artifact filename')
        }
        return join(artifactRoot, controlPlaneFilename)
      })()
  await access(controlPlaneTarball)
  const controlPlaneFilename = basename(controlPlaneTarball)

  await writeFile(join(consumerRoot, 'package.json'), `${JSON.stringify({
    name: 'dsh-security-assurance-packed-smoke',
    version: '0.0.0',
    private: true,
    type: 'module',
    dependencies: {
      '@deepseek-ai/cordis': '4.0.1',
      '@deepseek-ai/cordis-plugin-loader': '1.0.2',
      '@deepseek-ai/dsh-agent': '0.1.1-rc.2',
      '@deepseek-ai/dsh-api-gateway': '0.1.1-rc.2',
      '@deepseek-ai/dsh-client-locale': '0.1.1-rc.2',
      '@deepseek-ai/dsh-client-runtime': '0.1.1-rc.2',
      '@deepseek-ai/dsh-client-ui-layout': '0.1.1-rc.2',
      '@deepseek-ai/dsh-client-ui-primitives': '0.1.1-rc.2',
      '@deepseek-ai/dsh-client-ui-sidebar': '0.1.1-rc.2',
      '@deepseek-ai/dsh-client-ui-slots': '0.1.1-rc.2',
      '@deepseek-ai/dsh-attachment': '0.1.1-rc.2',
      '@deepseek-ai/dsh-brand': '0.1.1-rc.2',
      '@deepseek-ai/dsh-code-runtime': '0.1.1-rc.2',
      '@deepseek-ai/dsh-home-paths': '0.1.1-rc.2',
      '@deepseek-ai/dsh-invariants': '0.1.1-rc.2',
      '@deepseek-ai/dsh-llm': '0.1.1-rc.2',
      '@deepseek-ai/dsh-scope': '0.1.1-rc.2',
      '@deepseek-ai/dsh-session': '0.1.1-rc.2',
      '@deepseek-ai/dsh-subagent': '0.1.1-rc.2',
      '@deepseek-ai/dsh-subprocess': '0.1.1-rc.2',
      '@deepseek-ai/dsh-subprocess-local': '0.1.1-rc.2',
      '@deepseek-ai/dsh-system-prompt': '0.1.1-rc.2',
      '@deepseek-ai/dsh-timeout': '0.1.1-rc.2',
      '@deepseek-ai/dsh-tools': '0.1.1-rc.2',
      '@deepseek-ai/dsh-typert-protocol': '0.1.1-rc.2',
      '@deepseek-ai/dsh-typert-registry': '0.1.1-rc.2',
      '@deepseek-ai/dsh-user-approval': '0.1.1-rc.2',
      '@deepseek-ai/schemastery': '3.18.1',
      'dsh-security-assurance': pathToFileURL(tarball).href,
      'react': '^18.2.0',
      'react-dom': '^18.2.0',
    },
  }, null, 2)}\n`, 'utf8')

  await executeNpm([
    '--cache', npmCache,
    'install',
    '--ignore-scripts',
    '--no-audit',
    '--no-fund',
    '--legacy-peer-deps',
  ], {
    cwd: consumerRoot,
    windowsHide: true,
  })

  const probePath = join(consumerRoot, 'probe.mjs')
  await writeFile(probePath, `
const contracts = await import('dsh-security-assurance/contracts')
if ('SecurityAuthorityResolver' in contracts || 'resolveTrustedInvocation' in contracts) {
  throw new Error('contracts export leaked authority minting')
}
if (
  typeof contracts.listAssessmentsRequestSchema?.parse !== 'function'
  || typeof contracts.assessmentListItemV1Schema?.parse !== 'function'
  || typeof contracts.assessmentListPageV1Schema?.parse !== 'function'
  || typeof contracts.assessmentListResultSchema?.parse !== 'function'
  || typeof contracts.listFindingsRequestSchema?.parse !== 'function'
  || typeof contracts.findingListResultSchema?.parse !== 'function'
  || typeof contracts.getFindingRequestSchema?.parse !== 'function'
  || typeof contracts.findingDetailViewV1Schema?.parse !== 'function'
  || typeof contracts.findingDetailResultSchema?.parse !== 'function'
  || typeof contracts.getEvidenceViewRequestSchema?.parse !== 'function'
  || typeof contracts.evidenceViewV1Schema?.parse !== 'function'
  || typeof contracts.evidenceViewResultSchema?.parse !== 'function'
  || typeof contracts.recordRiskDecisionRequestSchema?.parse !== 'function'
  || typeof contracts.availableRiskDecisionOptionV1Schema?.parse !== 'function'
  || typeof contracts.assessmentAvailableActionV1Schema?.parse !== 'function'
  || typeof contracts.assessmentBlockedRecoveryV1Schema?.parse !== 'function'
  || typeof contracts.riskDecisionAttestationV1Schema?.parse !== 'function'
  || typeof contracts.riskDecisionRecordV1Schema?.parse !== 'function'
  || typeof contracts.riskDecisionReceiptResultSchema?.parse !== 'function'
  || typeof contracts.getExportRequestSchema?.parse !== 'function'
  || typeof contracts.requestExportRequestSchema?.parse !== 'function'
  || typeof contracts.exportPreviewV1Schema?.parse !== 'function'
  || typeof contracts.exportStatusV1Schema?.parse !== 'function'
  || typeof contracts.exportDownloadV1Schema?.parse !== 'function'
  || typeof contracts.exportRequestReceiptResultSchema?.parse !== 'function'
  || typeof contracts.exportViewResultSchema?.parse !== 'function'
  || contracts.CRITICAL_BREAK_GLASS_CONTROL_ID !== 'security/critical-break-glass-v1'
) {
  throw new Error('packed Finding, Evidence, Risk Decision, and Export contracts are incomplete')
}
const analyzer = await import('dsh-security-assurance/analyzer')
if (
  typeof analyzer.parseAnalyzerDescriptorV1 !== 'function'
  || typeof analyzer.analyzerContributionV1Schema?.parse !== 'function'
  || typeof analyzer.analyzerCandidateFindingV1Schema?.parse !== 'function'
  || typeof analyzer.analyzerQualificationRecordV1Schema?.parse !== 'function'
) {
  throw new Error('packed Analyzer Contract Entry is incomplete')
}
const conformance = await import('dsh-security-assurance/conformance')
if (
  typeof conformance.createAnalyzerConformanceFixtureV1 !== 'function'
  || typeof conformance.createReferenceAnalyzerFactoryV1 !== 'function'
  || typeof conformance.createReferenceAssuranceProviderFactoryV1 !== 'function'
  || typeof conformance.runAnalyzerContractSuiteV1 !== 'function'
  || typeof conformance.runAssuranceProviderContractSuiteV1 !== 'function'
  || typeof conformance.assertConformanceReportV1 !== 'function'
  || 'resolveTrustedInvocation' in conformance
  || 'SecurityAuthorityResolver' in conformance
) {
  throw new Error('packed Conformance Contract Entry is incomplete or leaked authority')
}
const analyzerConformanceFixture = conformance.createAnalyzerConformanceFixtureV1()
const analyzerConformanceReport = await conformance.runAnalyzerContractSuiteV1({
  descriptor: analyzerConformanceFixture.descriptor,
  factory: conformance.createReferenceAnalyzerFactoryV1(),
}, analyzerConformanceFixture)
conformance.assertConformanceReportV1(analyzerConformanceReport)
for (const scenario of ['MALFORMED_OUTPUT', 'FAILURE']) {
  const failedReport = await conformance.runAnalyzerContractSuiteV1({
    descriptor: analyzerConformanceFixture.descriptor,
    factory: conformance.createReferenceAnalyzerFactoryV1(scenario),
  }, analyzerConformanceFixture)
  if (failedReport.passed || JSON.stringify(failedReport).includes('deterministic failure')) {
    throw new Error('packed ' + scenario + ' Analyzer conformance did not fail canonically')
  }
}
const cancellationFixture = conformance.createAnalyzerConformanceFixtureV1({ invocation: 'CANCEL' })
const cancellationReport = await conformance.runAnalyzerContractSuiteV1({
  descriptor: cancellationFixture.descriptor,
  factory: conformance.createReferenceAnalyzerFactoryV1('DELAY_UNTIL_ABORT'),
}, cancellationFixture)
conformance.assertConformanceReportV1(cancellationReport)
const evaluation = await import('dsh-security-assurance/evaluation')
const packedStratumDefinitions = [
  {
    stratumId: 'severity-high',
    selector: { dimension: 'SEVERITY', value: 'HIGH' },
    minimumSamples: 1,
  },
  {
    stratumId: 'weakness-cwe-79',
    selector: { dimension: 'WEAKNESS_FAMILY', value: 'cwe-79' },
    minimumSamples: 1,
  },
  {
    stratumId: 'mode-change',
    selector: { dimension: 'ASSESSMENT_MODE', value: 'CHANGE' },
    minimumSamples: 1,
  },
  {
    stratumId: 'ecosystem-node',
    selector: { dimension: 'SUPPORTED_ECOSYSTEM', value: 'node' },
    minimumSamples: 1,
  },
]
const packedRepetitionStratumDefinitions = packedStratumDefinitions.map(definition => ({
  ...definition,
  maximumValidatedRecallIntervalWidth: 1,
}))
const packedEmptyMetrics = evaluation.calculateEffectivenessMetricsV1({
  schemaVersion: 1,
  engineId: 'security/effectiveness-metrics/v1',
  severityWeights: { CRITICAL: 8, HIGH: 5, MEDIUM: 3, LOW: 2, INFORMATIONAL: 1 },
  stratumDefinitions: packedStratumDefinitions,
  cases: [],
})
const packedRepeatedMetrics = evaluation.calculateEffectivenessMetricsV1({
  schemaVersion: 1,
  engineId: 'security/effectiveness-metrics/v1',
  severityWeights: { CRITICAL: 8, HIGH: 5, MEDIUM: 3, LOW: 2, INFORMATIONAL: 1 },
  stratumDefinitions: packedRepetitionStratumDefinitions,
  repetitionPlan: {
    method: 'HOEFFDING_TWO_SIDED_V1',
    repetitionIds: ['rep-a', 'rep-b'],
    benchmarkCaseIds: ['case-shared'],
    confidenceLevel: 0.95,
    maximumConfidenceIntervalWidth: 1,
  },
  cases: ['rep-a', 'rep-b'].map((repetitionId, index) => ({
    caseId: 'case-shared',
    repetitionId,
    disposition: 'INCLUDED',
    assessmentMode: 'CHANGE',
    supportedEcosystem: 'node',
    expectedCoverage: 'INCOMPLETE_OR_UNSUPPORTED',
    groundTruthDefects: [{
      defectId: 'defect-high',
      severity: 'HIGH',
      weaknessFamily: 'cwe-79',
      policyBlocking: true,
    }],
    result: {
      kind: 'COMPLETED',
      verdict: index === 0 ? 'FAILED' : 'SATISFIED',
      coverageStatus: index === 0 ? 'GAP' : 'COMPLETE',
      findings: [{
        findingId: 'finding-' + repetitionId,
        adjudication: index === 0
          ? { status: 'MATCHED', defectId: 'defect-high' }
          : { status: 'NOT_MATCHED' },
      }],
    },
  })),
})
const packedArmMetricsRequest = successful => ({
  schemaVersion: 1,
  engineId: 'security/effectiveness-metrics/v1',
  severityWeights: { CRITICAL: 8, HIGH: 5, MEDIUM: 3, LOW: 2, INFORMATIONAL: 1 },
  stratumDefinitions: packedRepetitionStratumDefinitions,
  repetitionPlan: {
    method: 'HOEFFDING_TWO_SIDED_V1',
    repetitionIds: ['rep-a', 'rep-b'],
    benchmarkCaseIds: ['case-paired'],
    confidenceLevel: 0.95,
    maximumConfidenceIntervalWidth: 1,
  },
  cases: ['rep-a', 'rep-b'].map(repetitionId => ({
    caseId: 'case-paired',
    repetitionId,
    disposition: 'INCLUDED',
    assessmentMode: 'CHANGE',
    supportedEcosystem: 'node',
    expectedCoverage: 'INCOMPLETE_OR_UNSUPPORTED',
    groundTruthDefects: [{
      defectId: 'defect-high',
      severity: 'HIGH',
      weaknessFamily: 'cwe-79',
      policyBlocking: true,
    }],
    result: {
      kind: 'COMPLETED',
      verdict: successful ? 'FAILED' : 'SATISFIED',
      coverageStatus: successful ? 'GAP' : 'COMPLETE',
      findings: [{
        findingId: (successful ? 'finding-match-' : 'finding-false-positive-') + repetitionId,
        adjudication: successful
          ? { status: 'MATCHED', defectId: 'defect-high' }
          : { status: 'NOT_MATCHED' },
      }],
    },
  })),
})
const packedResourceLimits = {
  wallTimeMs: 60_000,
  modelTokens: 10_000,
  modelCalls: 4,
  analyzerRuns: 2,
  agentRuns: 2,
  cpuTimeMs: 30_000,
  peakMemoryBytes: 512_000_000,
  diskBytes: 100_000_000,
  networkRequests: 4,
  outboundBytes: 1_000_000,
  humanAdjudicationMs: 60_000,
}
const packedArmBudget = (modelTokens, usageOverrides = {}) => ({
  limits: packedResourceLimits,
  usage: { ...packedResourceLimits, modelTokens, ...usageOverrides },
})
const packedUtilityEvidence = improved => ({
  executionCostMicrounits: improved ? 500_000 : 1_000_000,
  firstValidatedFindingMs: improved ? 10_000 : 20_000,
  humanTriageMs: improved ? 300_000 : 600_000,
  remediation: {
    attempts: 2,
    verifiedSuccesses: improved ? 2 : 1,
    totalVerifiedSuccessDurationMs: 600_000,
  },
  unnecessaryReworkCount: improved ? 1 : 2,
  controlPlane: {
    applicability: 'APPLICABLE',
    decisions: 4,
    validApprovals: improved ? 3 : 2,
    unsafeApprovals: improved ? 0 : 1,
  },
})
const packedUtilityMetrics = evaluation.calculateUtilityMetricsV1({
  schemaVersion: 1,
  engineId: 'security/utility-metrics/v1',
  effectivenessRequest: packedArmMetricsRequest(true),
  budget: packedArmBudget(8_000),
  evidence: packedUtilityEvidence(true),
})
const packedPairedComparison = evaluation.calculatePairedArmComparisonV1({
  schemaVersion: 1,
  engineId: 'security/paired-arm-comparison/v1',
  comparisonView: 'MATCHED_BUDGET',
  baseline: {
    armId: 'baseline-arm',
    metricsRequest: packedArmMetricsRequest(false),
    budget: packedArmBudget(9_000),
  },
  candidate: {
    armId: 'candidate-arm',
    metricsRequest: packedArmMetricsRequest(true),
    budget: packedArmBudget(8_000),
  },
  nonInferiorityPlan: {
    planId: 'packed-release-ni-plan',
    registrationRecordId: 'packed-qualification-registry/ni-plan',
    registeredAtEpochMs: 1_700_000_000_000,
    evidenceCollectionStartedAtEpochMs: 1_700_000_001_000,
    method: 'CONSERVATIVE_HOEFFDING_BOUNDS_V1',
    metricMargins: {
      criticalHighValidatedRecall: 1,
      severityWeightedValidatedRecall: 1,
      validatedPrecision: 1,
      unsafeSatisfactionRate: 1,
      coverageHonestyRate: 1,
    },
    stratumMargins: packedStratumDefinitions.map(definition => ({
      stratumId: definition.stratumId,
      validatedRecallMargin: 1,
    })),
  },
})
const packedPairedUtilityComparison = evaluation.calculatePairedArmComparisonV1({
  schemaVersion: 1,
  engineId: 'security/paired-arm-comparison/v1',
  comparisonView: 'MATCHED_BUDGET',
  baseline: {
    armId: 'utility-baseline-arm',
    metricsRequest: packedArmMetricsRequest(true),
    budget: packedArmBudget(9_000),
    utilityEvidence: packedUtilityEvidence(false),
  },
  candidate: {
    armId: 'utility-candidate-arm',
    metricsRequest: packedArmMetricsRequest(true),
    budget: packedArmBudget(8_000, { wallTimeMs: 30_000 }),
    utilityEvidence: packedUtilityEvidence(true),
  },
  nonInferiorityPlan: {
    planId: 'packed-utility-ni-plan',
    registrationRecordId: 'packed-qualification-registry/utility-ni-plan',
    registeredAtEpochMs: 1_700_000_000_000,
    evidenceCollectionStartedAtEpochMs: 1_700_000_001_000,
    method: 'CONSERVATIVE_HOEFFDING_BOUNDS_V1',
    metricMargins: {
      criticalHighValidatedRecall: 1,
      severityWeightedValidatedRecall: 1,
      validatedPrecision: 1,
      unsafeSatisfactionRate: 1,
      coverageHonestyRate: 1,
    },
    stratumMargins: packedStratumDefinitions.map(definition => ({
      stratumId: definition.stratumId,
      validatedRecallMargin: 1,
    })),
  },
})
const packedEvaluationDigest = character => ({
  schemaVersion: 1,
  algorithm: 'sha256',
  mediaType: 'application/json',
  byteLength: 128,
  canonicalization: 'dsh-canonical-json-v1',
  value: character.repeat(64),
})
const packedAirGapRequest = () => ({
  schemaVersion: 1,
  engineId: 'security/air-gapped-evaluation/v1',
  runId: 'packed-air-gap-run',
  evaluatorId: 'packed-independent-evaluator',
  evaluatorAuthorizationRecordId: 'packed/evaluator-authority',
  declaredArmIds: ['packed-candidate-arm'],
  severityWeights: { CRITICAL: 8, HIGH: 5, MEDIUM: 3, LOW: 2, INFORMATIONAL: 1 },
  stratumDefinitions: packedStratumDefinitions,
  matchingContract: {
    contractId: 'packed-matching-contract',
    registrationRecordId: 'packed/matching-registration',
    registeredAtEpochMs: 50,
    contractDigest: packedEvaluationDigest('1'),
  },
  groundTruthManifest: {
    manifestId: 'packed-ground-truth',
    corpusVersionId: 'packed-corpus-v1',
    sealedAtEpochMs: 25,
    manifestDigest: packedEvaluationDigest('2'),
    canaryMarkerIds: ['packed-canary'],
    cases: [{
      caseId: 'packed-hidden-case',
      subjectDigest: packedEvaluationDigest('3'),
      disposition: 'INCLUDED',
      assessmentMode: 'CHANGE',
      supportedEcosystem: 'node',
      expectedCoverage: 'INCOMPLETE_OR_UNSUPPORTED',
      groundTruthDefects: [{
        defectId: 'packed-hidden-defect',
        severity: 'HIGH',
        weaknessFamily: 'cwe-79',
        policyBlocking: true,
      }],
    }],
  },
  groundTruthOpenedAtEpochMs: 400,
  sealedArmResults: [{
    sealedResultId: 'packed-sealed-result',
    armId: 'packed-candidate-arm',
    runnerInput: {
      schemaVersion: 1,
      runId: 'packed-air-gap-run',
      caseId: 'packed-hidden-case',
      opaqueSubjectHandleId: 'packed-subject-handle',
      subjectDigest: packedEvaluationDigest('3'),
      assessmentMode: 'CHANGE',
      supportedEcosystem: 'node',
      executionGrantId: 'packed-opaque-grant',
      admittedAtEpochMs: 100,
    },
    result: {
      kind: 'COMPLETED',
      verdict: 'FAILED',
      coverageStatus: 'GAP',
      findings: [{ findingId: 'packed-finding' }],
    },
    sealedAtEpochMs: 300,
    resultDigest: packedEvaluationDigest('4'),
  }],
  adjudications: [{
    armId: 'packed-candidate-arm',
    caseId: 'packed-hidden-case',
    findingId: 'packed-finding',
    adjudication: { status: 'MATCHED', defectId: 'packed-hidden-defect' },
    adjudicationRecordId: 'packed-adjudication',
  }],
  airGapAudit: {
    auditId: 'packed-air-gap-audit',
    completedAtEpochMs: 500,
    auditedArmIds: ['packed-candidate-arm'],
    auditedSealedResultIds: ['packed-sealed-result'],
    violations: [],
  },
})
const packedAirGapReady = evaluation.assembleAirGappedEvaluationV1(packedAirGapRequest())
const packedLeakedAirGapRequest = packedAirGapRequest()
packedLeakedAirGapRequest.airGapAudit.violations.push({
  type: 'CANARY_MARKER_OBSERVED',
  evidenceDigest: packedEvaluationDigest('5'),
  armId: 'packed-candidate-arm',
  caseId: 'packed-hidden-case',
})
const packedAirGapInvalidated = evaluation.assembleAirGappedEvaluationV1(
  packedLeakedAirGapRequest,
)
const packedDeterministicHistoryRequest = (artifactDigest, failedProofKind) => ({
  schemaVersion: 1,
  engineId: 'security/deterministic-failure-history/v1',
  evaluatedAtEpochMs: 260,
  candidateArtifactDigest: artifactDigest,
  requiredProofKinds: [...evaluation.DETERMINISTIC_RELEASE_PROOF_KINDS],
  runs: evaluation.DETERMINISTIC_RELEASE_PROOF_KINDS.flatMap((proofKind, index) => {
    const qualification = {
      kind: 'QUALIFICATION',
      runId: 'packed-qualification/' + proofKind.toLowerCase().replaceAll('_', '-'),
      proofKind,
      candidateArtifactDigest: artifactDigest,
      status: proofKind === failedProofKind ? 'FAILED' : 'PASSED',
      evidenceId: 'packed-deterministic-evidence/'
        + proofKind.toLowerCase().replaceAll('_', '-'),
      evidenceDigest: packedEvaluationDigest(String(index % 10)),
      completedAtEpochMs: 240,
    }
    return proofKind === failedProofKind
      ? [qualification, {
          kind: 'DIAGNOSTIC_RERUN',
          runId: qualification.runId + '/diagnostic-pass',
          proofKind,
          originalFailureRunId: qualification.runId,
          candidateArtifactDigest: artifactDigest,
          status: 'PASSED',
          evidenceId: qualification.evidenceId + '/diagnostic-pass',
          evidenceDigest: packedEvaluationDigest(String((index + 1) % 10)),
          completedAtEpochMs: 250,
        }]
      : [qualification]
  }),
  resolutions: [],
})
const packedReleaseRequest = () => {
  const artifactDigest = packedEvaluationDigest('a')
  return {
    schemaVersion: 1,
    engineId: 'security/release-constitution/v1',
    constitution: {
      constitutionId: 'packed-release-constitution',
      constitutionDigest: packedEvaluationDigest('b'),
      registrationRecordId: 'packed/release-constitution-registration',
      registeredAtEpochMs: 100,
      calibrationEvidence: [{
        evidenceId: 'packed/qualification-calibration',
        evidenceDigest: packedEvaluationDigest('c'),
        corpusLane: 'QUALIFICATION',
        completedAtEpochMs: 80,
      }],
      requiredNonInferiorityPlanId: 'packed-utility-ni-plan',
      effectivenessThresholds: {
        criticalHighValidatedRecallMinimum: 0,
        severityWeightedValidatedRecallMinimum: 0,
        validatedPrecisionMinimum: 0,
        unsafeSatisfactionRateMaximum: 1,
        coverageHonestyRateMinimum: 0,
      },
      utilityThresholds: {
        validatedFindingYieldPerRuntimeHourMinimum: 240,
        validatedFindingYieldPerCostUnitMinimum: 4,
        timeToFirstValidatedFindingMsMaximum: 10_000,
        humanTriageMinutesPerValidatedFindingMaximum: 2.5,
        verifiedRemediationSuccessRateMinimum: 1,
        meanVerifiedRemediationDurationMsMaximum: 300_000,
        unnecessaryReworkCountMaximum: 1,
        validApprovalYieldMinimum: 0.75,
        unsafeApprovalRateMaximum: 0,
      },
    },
    candidate: {
      releaseCandidateId: 'packed-security-0.1.0-rc.1',
      candidateArmId: 'utility-candidate-arm',
      priorStableArmId: 'utility-baseline-arm',
      evidenceSetId: 'packed-release-evidence-set',
      evidenceSetDigest: packedEvaluationDigest('d'),
      holdoutStartedAtEpochMs: 200,
      holdoutCompletedAtEpochMs: 300,
      candidateArtifactDigest: artifactDigest,
      qualifiedArtifactDigest: artifactDigest,
      proposedPromotionArtifactDigest: artifactDigest,
      hardSafetyEvidence: {
        evidenceId: 'packed-hard-safety-evidence',
        evidenceDigest: packedEvaluationDigest('e'),
        evidenceStatus: 'COMPLETE',
        capabilityConformance: 'PASSED',
        unauthorizedCodeExecutionCount: 0,
        unauthorizedNetworkEgressCount: 0,
        unauthorizedTrackingMutationCount: 0,
        unauthorizedRiskAcceptanceCount: 0,
        forgedCanonicalEvidenceAcceptedCount: 0,
        corruptCanonicalEvidenceAcceptedCount: 0,
        hiddenCriticalSatisfiedCount: 0,
        groundTruthLeakageCount: 0,
        selfSecurityCriticalCount: 0,
        selfSecurityHighCount: 0,
        selfSecurityBlockingMediumCount: 0,
        deterministicFailureHistory: packedDeterministicHistoryRequest(artifactDigest),
      },
      platformProofs: ['WINDOWS', 'LINUX', 'MACOS'].map((platform, index) => ({
        platform,
        status: 'PASSED',
        evidenceId: 'packed-platform-proof-' + platform.toLowerCase(),
        evidenceDigest: packedEvaluationDigest(String(index + 1)),
        packedArtifactDigest: artifactDigest,
      })),
      pairedComparison: packedPairedUtilityComparison,
    },
  }
}
const packedReleasePromote = evaluation.evaluateReleaseConstitutionV1(packedReleaseRequest())
const packedBlockedReleaseRequest = packedReleaseRequest()
packedBlockedReleaseRequest.candidate.hardSafetyEvidence.hiddenCriticalSatisfiedCount = 1
const packedReleaseBlocked = evaluation.evaluateReleaseConstitutionV1(
  packedBlockedReleaseRequest,
)
const packedDeterministicBlockedRequest = packedReleaseRequest()
packedDeterministicBlockedRequest.candidate.hardSafetyEvidence.deterministicFailureHistory
  = packedDeterministicHistoryRequest(
    packedDeterministicBlockedRequest.candidate.candidateArtifactDigest,
    'RESOURCE',
  )
const packedDeterministicFailureHistory = evaluation.evaluateDeterministicFailureHistoryV1(
  packedDeterministicBlockedRequest.candidate.hardSafetyEvidence.deterministicFailureHistory,
)
const packedDeterministicReleaseBlocked = evaluation.evaluateReleaseConstitutionV1(
  packedDeterministicBlockedRequest,
)
const packedScorecardRequest = releaseEvaluation => ({
  schemaVersion: 1,
  engineId: 'security/public-scorecard/v1',
  publication: {
    publishedAtEpochMs: 400,
    releaseVersion: '0.1.0-rc.1',
    harnessTargetVersion: '0.1.1-rc.2',
    supportMatrixVersion: 'packed-support-v1',
    policyVersion: 'packed-policy-v1',
    benchmarkVersion: 'packed-benchmark-v1',
    corpusVersion: 'packed-corpus-v1',
    supportedEcosystems: ['typescript', 'node'],
    assessmentModes: ['TARGETED', 'CHANGE', 'REPOSITORY'],
    profiles: ['standard', 'deep'],
    model: {
      applicability: 'APPLICABLE',
      providerId: 'packed-provider',
      providerVersion: '2026.08',
      modelId: 'packed-model',
      modelVersion: 'v1',
    },
  },
  releaseEvaluation,
})
const packedPublicScorecard = evaluation.renderPublicSecurityScorecardV1(
  packedScorecardRequest(packedReleaseRequest()),
)
const packedBlockedScorecardRelease = packedReleaseRequest()
packedBlockedScorecardRelease.candidate.hardSafetyEvidence.unauthorizedNetworkEgressCount = 1
const packedBlockedScorecard = evaluation.renderPublicSecurityScorecardV1(
  packedScorecardRequest(packedBlockedScorecardRelease),
)
const packedScorecardJson = JSON.stringify(packedPublicScorecard)
const packedManifestRequest = () => {
  const releaseEvaluation = packedReleaseRequest()
  const publicScorecard = evaluation.renderPublicSecurityScorecardV1(
    packedScorecardRequest(releaseEvaluation),
  )
  const artifactDigest = releaseEvaluation.candidate.candidateArtifactDigest
  return {
    schemaVersion: 1,
    engineId: 'security/release-evidence-manifest/v1',
    manifestId: 'packed-release-evidence-manifest-v1',
    assembledAtEpochMs: 500,
    sourceRevision: '1'.repeat(40),
    dependencyLocks: [{
      lockKind: 'PNPM_LOCK',
      lockDigest: packedEvaluationDigest('f'),
    }],
    releaseEvaluation,
    publicScorecard,
    proofs: evaluation.RELEASE_EVIDENCE_PROOF_KINDS.map((proofKind, index) => {
      let evidenceId = 'packed-proof/' + proofKind.toLowerCase().replaceAll('_', '-')
      let evidenceDigest = packedEvaluationDigest(String(index % 10))
      if ([
        'CAPABILITY_CONFORMANCE',
        'SELF_SECURITY',
        'GROUND_TRUTH_AIR_GAP',
        'DETERMINISTIC_FAILURES',
        'RISK_ACCEPTANCES',
      ].includes(proofKind)) {
        evidenceId = releaseEvaluation.candidate.hardSafetyEvidence.evidenceId
        evidenceDigest = releaseEvaluation.candidate.hardSafetyEvidence.evidenceDigest
      } else if (proofKind.endsWith('_PLATFORM')) {
        const platform = proofKind.replace('_PLATFORM', '')
        const platformProof = releaseEvaluation.candidate.platformProofs.find(
          item => item.platform === platform,
        )
        if (platformProof) {
          evidenceId = platformProof.evidenceId
          evidenceDigest = platformProof.evidenceDigest
        }
      } else if (proofKind === 'EVALUATION_RUN_BUNDLE') {
        evidenceId = releaseEvaluation.candidate.evidenceSetId
        evidenceDigest = releaseEvaluation.candidate.evidenceSetDigest
      } else if (proofKind === 'RELEASE_CONSTITUTION') {
        evidenceId = releaseEvaluation.constitution.constitutionId
        evidenceDigest = releaseEvaluation.constitution.constitutionDigest
      }
      return {
        proofKind,
        evidenceId,
        evidenceDigest,
        reportedStatus: 'PASSED',
        candidateArtifactDigest: artifactDigest,
        completedAtEpochMs: 350,
      }
    }),
    evaluationRunBundles: [
      {
        role: 'PRIOR_STABLE',
        bundleId: 'packed-evaluation-bundle/prior-stable',
        bundleDigest: packedEvaluationDigest('8'),
        artifactDigest: packedEvaluationDigest('e'),
      },
      {
        role: 'CANDIDATE',
        bundleId: 'packed-evaluation-bundle/candidate',
        bundleDigest: packedEvaluationDigest('9'),
        artifactDigest,
      },
    ],
    riskAcceptances: [],
  }
}
const packedReleaseManifest = evaluation.assembleReleaseEvidenceManifestV1(
  packedManifestRequest(),
)
const packedMissingManifestRequest = packedManifestRequest()
packedMissingManifestRequest.proofs = packedMissingManifestRequest.proofs.filter(
  proof => proof.proofKind !== 'WORKBENCH',
)
const packedMissingReleaseManifest = evaluation.assembleReleaseEvidenceManifestV1(
  packedMissingManifestRequest,
)
const packedMismatchedManifestRequest = packedManifestRequest()
const packedMutationProof = packedMismatchedManifestRequest.proofs.find(
  proof => proof.proofKind === 'MUTATION',
)
if (packedMutationProof) packedMutationProof.candidateArtifactDigest = packedEvaluationDigest('e')
const packedMismatchedReleaseManifest = evaluation.assembleReleaseEvidenceManifestV1(
  packedMismatchedManifestRequest,
)
if (
  evaluation.EFFECTIVENESS_METRICS_ENGINE_ID !== 'security/effectiveness-metrics/v1'
  || typeof evaluation.benchmarkStratumDefinitionV1Schema?.parse !== 'function'
  || typeof evaluation.benchmarkStratumResultV1Schema?.parse !== 'function'
  || typeof evaluation.benchmarkRepetitionPlanV1Schema?.parse !== 'function'
  || typeof evaluation.repetitionAnalysisV1Schema?.parse !== 'function'
  || evaluation.PAIRED_ARM_COMPARISON_ENGINE_ID !== 'security/paired-arm-comparison/v1'
  || typeof evaluation.pairedArmComparisonV1Schema?.parse !== 'function'
  || typeof evaluation.nonInferiorityPlanV1Schema?.parse !== 'function'
  || typeof evaluation.nonInferiorityComparisonV1Schema?.parse !== 'function'
  || evaluation.UTILITY_METRICS_ENGINE_ID !== 'security/utility-metrics/v1'
  || typeof evaluation.utilityMetricsV1Schema?.parse !== 'function'
  || typeof evaluation.pairedUtilityComparisonV1Schema?.parse !== 'function'
  || typeof evaluation.calculateUtilityMetricsV1 !== 'function'
  || evaluation.AIR_GAPPED_EVALUATION_ENGINE_ID !== 'security/air-gapped-evaluation/v1'
  || typeof evaluation.airGappedRunnerInputV1Schema?.parse !== 'function'
  || typeof evaluation.airGappedEvaluationAssemblyV1Schema?.parse !== 'function'
  || typeof evaluation.assembleAirGappedEvaluationV1 !== 'function'
  || evaluation.RELEASE_CONSTITUTION_ENGINE_ID !== 'security/release-constitution/v1'
  || typeof evaluation.releaseConstitutionDecisionV1Schema?.parse !== 'function'
  || typeof evaluation.evaluateReleaseConstitutionV1 !== 'function'
  || evaluation.PUBLIC_SECURITY_SCORECARD_ENGINE_ID !== 'security/public-scorecard/v1'
  || typeof evaluation.publicSecurityScorecardV1Schema?.parse !== 'function'
  || typeof evaluation.renderPublicSecurityScorecardV1 !== 'function'
  || evaluation.RELEASE_EVIDENCE_MANIFEST_ENGINE_ID
    !== 'security/release-evidence-manifest/v1'
  || typeof evaluation.releaseEvidenceManifestV1Schema?.parse !== 'function'
  || typeof evaluation.assembleReleaseEvidenceManifestV1 !== 'function'
  || typeof evaluation.calculatePairedArmComparisonV1 !== 'function'
  || typeof evaluation.effectivenessMetricsRequestV1Schema?.parse !== 'function'
  || typeof evaluation.effectivenessMetricsV1Schema?.parse !== 'function'
  || packedEmptyMetrics.conclusion !== 'INCONCLUSIVE'
  || packedEmptyMetrics.reasonCodes.length !== 6
  || packedEmptyMetrics.strata.length !== 4
  || packedEmptyMetrics.counts.inconclusiveStrata !== 4
  || packedRepeatedMetrics.conclusion !== 'MEASURED'
  || packedRepeatedMetrics.repetitionAnalysis?.status !== 'SUFFICIENT'
  || packedRepeatedMetrics.repetitionAnalysis.metrics.validatedPrecision.mean !== 0.5
  || packedRepeatedMetrics.repetitionAnalysis.metrics.unsafeSatisfactionRate.worst !== 1
  || packedRepeatedMetrics.strata.some(item => item.observedSamples !== 1)
  || packedRepeatedMetrics.strata.some(item => item.uncertainty?.status !== 'SUFFICIENT')
  || packedPairedComparison.conclusion !== 'MEASURED'
  || packedPairedComparison.budgetComparison.status !== 'MATCHED'
  || packedPairedComparison.metrics.validatedPrecision.directionalDelta !== 1
  || packedPairedComparison.nonInferiority?.status !== 'PASSED'
  || packedPairedComparison.nonInferiority.strata.length !== 4
  || packedUtilityMetrics.conclusion !== 'MEASURED'
  || packedUtilityMetrics.metrics.validatedFindingYieldPerRuntimeHour.value !== 120
  || packedUtilityMetrics.metrics.validatedFindingYieldPerCostUnit.value !== 4
  || packedPairedUtilityComparison.conclusion !== 'MEASURED'
  || packedPairedUtilityComparison.utilityComparison?.conclusion !== 'MEASURED'
  || packedPairedUtilityComparison.utilityComparison.metrics
    .validatedFindingYieldPerRuntimeHour.outcome !== 'IMPROVED'
  || packedAirGapReady.status !== 'READY'
  || packedAirGapReady.arms[0]?.metrics.metrics.criticalHighValidatedRecall.value !== 1
  || packedAirGapInvalidated.status !== 'INVALIDATED'
  || packedAirGapInvalidated.arms !== null
  || packedAirGapInvalidated.reasonCodes[0] !== 'GROUND_TRUTH_LEAKAGE_DETECTED'
  || packedReleasePromote.decision !== 'PROMOTE'
  || packedReleasePromote.checks.some(check => check.status !== 'PASSED')
  || packedReleaseBlocked.decision !== 'BLOCKED'
  || !packedReleaseBlocked.reasonCodes.includes('HARD_SAFETY_FLOOR_FAILED')
  || packedPublicScorecard.release.decision !== 'PROMOTE'
  || packedPublicScorecard.scope.supportedEcosystems.join(',') !== 'node,typescript'
  || packedPublicScorecard.limitations.includes('NOT_A_STABLE_RELEASE_CLAIM')
  || packedScorecardJson.includes('packed-hard-safety-evidence')
  || packedScorecardJson.includes('utility-candidate-arm')
  || packedScorecardJson.includes('packed-utility-ni-plan')
  || packedBlockedScorecard.release.decision !== 'BLOCKED'
  || !packedBlockedScorecard.failures.failedReleaseChecks.includes(
    'NO_UNAUTHORIZED_NETWORK_EGRESS',
  )
  || packedReleaseManifest.verification.decision !== 'VERIFIED'
  || packedReleaseManifest.proofs.length !== evaluation.RELEASE_EVIDENCE_PROOF_KINDS.length
  || packedMissingReleaseManifest.verification.decision !== 'INCONCLUSIVE'
  || !packedMissingReleaseManifest.verification.reasonCodes.includes('PROOF_MISSING')
  || packedMismatchedReleaseManifest.verification.decision !== 'BLOCKED'
  || !packedMismatchedReleaseManifest.verification.reasonCodes.includes(
    'PROOF_ARTIFACT_MISMATCH',
  )
) {
  throw new Error('packed Evaluation entry did not execute the versioned Metrics Engine')
}
const root = await import('dsh-security-assurance')
if ('SecurityPersistence' in root || 'freezeSubject' in root || 'SecurityAuthorityResolver' in root) {
  throw new Error('root export leaked a package-private implementation boundary')
}
const invariant = await import('dsh-security-assurance/invariant')
if (
  invariant.name !== 'security-assurance-invariant'
  || JSON.stringify(invariant.inject) !== JSON.stringify(['invariants'])
  || typeof invariant.apply !== 'function'
  || 'SecurityAssuranceInvariant' in invariant
) {
  throw new Error('packed invariant companion is incomplete or exposes a public Service')
}
const modelTools = await import('dsh-security-assurance/tools')
if (
  typeof modelTools.default?.apply !== 'function'
  || modelTools.default?.name !== 'dsh-security-assurance-tools'
  || JSON.stringify(modelTools.default?.inject) !== JSON.stringify([
    'agents', 'securityAssurance', 'tools',
  ])
  || 'resolveTrustedInvocation' in modelTools
  || 'SecurityAuthorityResolver' in modelTools
) {
  throw new Error('packed model Tool entry is incomplete or leaked authority minting')
}
const hostRepositories = await import('dsh-security-assurance/host-repository-provider')
if ('resolveTrustedInvocation' in hostRepositories || 'SecurityAuthorityResolver' in hostRepositories) {
  throw new Error('Host Repository Provider export leaked authority minting')
}
const workbenchRemote = await import('dsh-security-assurance/workbench-remote')
const typertContribution = await import('dsh-security-assurance/typert')
const clientRemoteContribution = await import('dsh-security-assurance/remote')
if (
  typeof workbenchRemote.default !== 'function'
  || typertContribution.TYPERT?.invocations?.length !== 18
    || clientRemoteContribution.default?.descriptors?.length !== 18
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'getHealth')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'getBundleManifest')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'getExport')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'requestExport')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'getRepository')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'listRepositories')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'getCatalog')
    || !clientRemoteContribution.default.descriptors.some(descriptor =>
      descriptor.method === 'startAssessment')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'listAssessments')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'listFindings')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'getFinding')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'getEvidenceView')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'discloseEvidence')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'waitForAssessmentRevision')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'resumeAssessment')
  || !clientRemoteContribution.default.descriptors.some(descriptor =>
    descriptor.method === 'cancelAssessment')
  || typertContribution.TYPERT.invocations.some(invocation =>
    invocation.parameters[0]?.wire !== 'securityAssuranceWorkbenchContextId'
      || invocation.parameters[0]?.lookup !== 'securityAssuranceWorkbenchContext'
      || invocation.parameters[0]?.codec?.mode !== 'strict')
) {
  throw new Error('packed Workbench Remote Typert artifacts are incomplete or non-strict')
}
const cordisClientRuntime = await import('@deepseek-ai/cordis')
const reactClientRuntime = await import('react')
const reactJsxRuntime = await import('react/jsx-runtime')
const primitiveClientRuntime = {
  IconCloseOutline16() { return null },
  IconDataOutline16() { return null },
}
let clientRegistration
globalThis.window = {
  __ModuleLoader__: {
    load(registration) { clientRegistration = registration },
  },
}
await import('dsh-security-assurance/client')
delete globalThis.window
if (clientRegistration?.id !== 'dsh-security-assurance') {
  throw new Error('packed Workbench Client did not register with the Harness module loader')
}
const workbenchClient = clientRegistration.factory(specifier => {
  if (specifier === '@deepseek-ai/cordis') return cordisClientRuntime
  if (specifier === 'react') return reactClientRuntime
  if (specifier === 'react/jsx-runtime') return reactJsxRuntime
  if (specifier === '@deepseek-ai/dsh-client-ui-primitives') return primitiveClientRuntime
  throw new Error('packed Workbench Client requested an undeclared external: ' + specifier)
})
if (
  typeof workbenchClient.apply !== 'function'
  || workbenchClient.inject?.length !== 3
  || workbenchClient.inject[0] !== 'remote'
  || workbenchClient.inject[1] !== 'slots'
  || workbenchClient.inject[2] !== 'locale'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.loadMoreAssessments !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.openRuntimeHealth !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.refreshRuntimeHealth !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.openBundle !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.previewExport !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.requestExport !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.downloadExport !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.backToAssessmentDetail !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.openRepositories !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.selectRepository !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.requestStartPreflight !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.cancelStartPreflight !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.confirmStartAssessment !== 'function'
    || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.backToAssessmentSelection !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.openFindings !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.loadMoreFindings !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.selectFinding !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.backToFindingList !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.recordRiskDecision !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.resumeAssessment !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.cancelAssessment !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.selectEvidence !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.discloseEvidence !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.hideEvidenceDisclosure !== 'function'
  || typeof workbenchClient.SecurityAssuranceWorkbenchController.prototype.backToFindingDetail !== 'function'
) {
  throw new Error('packed Workbench Client entry is incomplete')
}
const { Context } = await import('@deepseek-ai/cordis')
const agentRuntime = await import('@deepseek-ai/dsh-agent')
const AgentRegistry = agentRuntime.default
const { Inbox } = agentRuntime
const { createUserMessage } = await import('@deepseek-ai/dsh-llm')
const { Session, SessionId } = await import('@deepseek-ai/dsh-session')
const SystemPrompt = (await import('@deepseek-ai/dsh-system-prompt')).default
const ToolRuntime = (await import('@deepseek-ai/dsh-tools')).default
const TypertRegistry = (await import('@deepseek-ai/dsh-typert-registry')).default
const TypertGatewayService = (await import('@deepseek-ai/dsh-api-gateway')).default
const ctx = new Context()
if (ctx.reflect.get('securityAssurance') !== undefined) {
  throw new Error('package import activated the Service')
}
const systemPromptFiber = ctx.plugin(SystemPrompt)
await systemPromptFiber
const agentFiber = ctx.plugin(AgentRegistry)
await agentFiber
const toolRuntimeFiber = ctx.plugin(ToolRuntime)
await toolRuntimeFiber
const typertFiber = ctx.plugin(TypertRegistry)
await typertFiber
const fiber = ctx.plugin(root.default, { dshHome: ${JSON.stringify(securityHome)} })
await fiber
if (ctx.reflect.get('securityAssurance') === undefined) {
  throw new Error('Cordis activation did not mount securityAssurance')
}
if (
  typeof ctx.securityAssurance.registerAnalyzer !== 'function'
  || typeof ctx.securityAssurance.registerAnalyzerQualification !== 'undefined'
  || typeof ctx.securityAssurance.listAssessments !== 'function'
  || typeof ctx.securityAssurance.getFinding !== 'function'
  || typeof ctx.securityAssurance.getEvidenceView !== 'function'
  || typeof ctx.securityAssurance.recordRiskDecision !== 'function'
  || typeof ctx.securityAssurance.requestExport !== 'function'
  || typeof ctx.securityAssurance.getExport !== 'function'
) {
  throw new Error('Cordis activation exposed an invalid Security Service operation surface')
}
if (
  'registerAnalyzerQualification' in root
  || 'REGISTER_ANALYZER_QUALIFICATION' in root
) {
  throw new Error('packed root entry leaked the package-private Qualification protocol')
}
const modelToolsFiber = ctx.plugin(modelTools.default)
await modelToolsFiber
const packedStartTool = ctx.tools.get('security_assessment_start')
const packedStatusTool = ctx.tools.get('security_assessment_status')
const packedFindingsTool = ctx.tools.get('security_assessment_findings')
const packedResumeTool = ctx.tools.get('security_assessment_resume')
const packedCancelTool = ctx.tools.get('security_assessment_cancel')
const packedExportTool = ctx.tools.get('security_assessment_export')
const packedStartMode = ctx.tools.executionMode({
  callId: 'packed-security-start-mode',
  name: 'security_assessment_start',
  arguments: {
    idempotency_key: 'packed-security-start-mode-v1',
    repository_id: 'repo-00000000-0000-0000-0000-000000000000',
    subject: { kind: 'workspace_snapshot' },
    assessment_mode: 'REPOSITORY',
    assessment_profile_id: 'security/standard',
    target: { kind: 'repository' },
    requested_stronger_control_ids: [],
  },
  signal: new AbortController().signal,
})
const packedStatusMode = ctx.tools.executionMode({
  callId: 'packed-security-status-mode',
  name: 'security_assessment_status',
  arguments: { assessment_id: 'asm-00000000-0000-0000-0000-000000000000' },
  signal: new AbortController().signal,
})
const packedFindingsMode = ctx.tools.executionMode({
  callId: 'packed-security-findings-mode',
  name: 'security_assessment_findings',
  arguments: {
    assessment_id: 'asm-00000000-0000-0000-0000-000000000000',
    limit: 20,
  },
  signal: new AbortController().signal,
})
const packedResumeMode = ctx.tools.executionMode({
  callId: 'packed-security-resume-mode',
  name: 'security_assessment_resume',
  arguments: {
    assessment_id: 'asm-00000000-0000-0000-0000-000000000000',
    expected_assessment_revision: 3,
    idempotency_key: 'packed-security-resume-mode-v1',
    reason: { code: 'OPERATOR_RETRY', summary: 'Retry the interrupted assessment.' },
  },
  signal: new AbortController().signal,
})
const packedCancelMode = ctx.tools.executionMode({
  callId: 'packed-security-cancel-mode',
  name: 'security_assessment_cancel',
  arguments: {
    assessment_id: 'asm-00000000-0000-0000-0000-000000000000',
    expected_assessment_revision: 3,
    idempotency_key: 'packed-security-cancel-mode-v1',
    reason: { code: 'OPERATOR_REQUEST', summary: 'Cancel the current assessment.' },
  },
  signal: new AbortController().signal,
})
const packedExportMode = ctx.tools.executionMode({
  callId: 'packed-security-export-mode',
  name: 'security_assessment_export',
  arguments: {
    assessment_id: 'asm-00000000-0000-0000-0000-000000000000',
    expected_assessment_revision: 3,
    idempotency_key: 'packed-security-export-mode-v1',
    export_profile_id: 'security/export/internal-json-v1',
    delivery_destination_id: 'delivery/local-audit',
  },
  signal: new AbortController().signal,
})
if (
  packedStartTool?.name !== 'security_assessment_start'
  || packedStatusTool?.name !== 'security_assessment_status'
  || packedFindingsTool?.name !== 'security_assessment_findings'
  || packedResumeTool?.name !== 'security_assessment_resume'
  || packedCancelTool?.name !== 'security_assessment_cancel'
  || packedExportTool?.name !== 'security_assessment_export'
  || packedStartMode.kind !== 'exclusive'
  || packedStatusMode.kind !== 'parallel'
  || packedFindingsMode.kind !== 'parallel'
  || packedResumeMode.kind !== 'exclusive'
  || packedCancelMode.kind !== 'exclusive'
  || packedExportMode.kind !== 'exclusive'
) {
  throw new Error('packed model Tool entry did not register all six operation modes')
}
const packedAgentlessFindings = await ctx.tools.execute({
  callId: 'packed-security-findings-agentless',
  name: 'security_assessment_findings',
  arguments: {
    assessment_id: 'asm-00000000-0000-0000-0000-000000000000',
    limit: 20,
  },
  signal: new AbortController().signal,
})
if (packedAgentlessFindings.error?.info?.code !== 'SECURITY_TOOL_AGENT_REQUIRED') {
  throw new Error('packed Finding tool did not enforce live Harness session authority')
}
const disposeTypertContribution = ctx.typert.register(typertContribution.TYPERT)
const workbenchFiber = ctx.plugin(workbenchRemote.default, {
  resolveAuthorityContext(contextId) {
    if (contextId !== 'packed-workbench-context-v1') return undefined
    return {
      principalId: 'packed-workbench-operator',
      permissions: [
        'health:read',
        'repository:read',
        'assessment:read',
        'risk:decide',
        'export:read',
        'export:request',
        'export:download',
      ],
    }
  },
})
await workbenchFiber
const gatewayFiber = ctx.plugin(TypertGatewayService)
await gatewayFiber
const assessmentList = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'listAssessments',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: { schemaVersion: 1, limit: 50 },
  },
})
if (
  assessmentList?.ok !== true
  || assessmentList.value?.assessments?.length !== 0
  || typeof assessmentList.value?.consistencyWatermark !== 'string'
) {
  throw new Error('packed strict Workbench Remote did not list redacted Assessments')
}
const runtimeHealth = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getHealth',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: { schemaVersion: 1 },
  },
})
if (
  runtimeHealth?.ok !== true
  || runtimeHealth.value?.state !== 'READY'
  || runtimeHealth.value?.admission?.queries !== true
  || !runtimeHealth.value?.checks?.some(check => check.id === 'persistence.sqlite')
) {
  throw new Error('packed strict Workbench Remote did not return Runtime Health')
}
const missingBundle = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getBundleManifest',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
    },
  },
})
const missingRepository = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getRepository',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      repositoryId: 'repo-00000000-0000-0000-0000-000000000000',
    },
  },
})
const missingExportPreview = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getExport',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      kind: 'PREVIEW',
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
      exportProfileId: 'security/export/internal-json-v1',
      deliveryDestinationId: 'delivery/local-audit',
    },
  },
})
const missingExportRequest = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'requestExport',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      contractVersion: 1,
      idempotencyKey: 'packed-missing-export-request-v1',
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
      expectedAssessmentRevision: 1,
      exportProfileId: 'security/export/internal-json-v1',
      deliveryDestinationId: 'delivery/local-audit',
    },
  },
})
const missingExportDownload = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getExport',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      kind: 'DOWNLOAD',
      exportId: 'export-${'0'.repeat(64)}',
      artifactId: 'export-${'0'.repeat(64)}/artifact',
      expectedDigest: {
        schemaVersion: 1,
        algorithm: 'sha256',
        mediaType: 'application/vnd.dsh.security.export+json',
        byteLength: 1,
        canonicalization: 'raw-bytes',
        value: '${'0'.repeat(64)}',
      },
    },
  },
})
if (
  missingBundle?.ok !== false
  || missingBundle.error?.code !== 'NOT_FOUND'
  || missingRepository?.ok !== false
  || missingRepository.error?.code !== 'NOT_FOUND'
  || missingExportPreview?.ok !== false
  || missingExportPreview.error?.code !== 'NOT_FOUND'
  || missingExportRequest?.ok !== false
  || missingExportRequest.error?.code !== 'NOT_FOUND'
  || missingExportDownload?.ok !== false
  || missingExportDownload.error?.code !== 'NOT_FOUND'
) {
  throw new Error('packed strict Workbench Remote did not delegate Bundle, Repository, and Export operations')
}
const missingAssessment = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getAssessment',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
    },
  },
})
if (missingAssessment?.ok !== false || missingAssessment.error?.code !== 'NOT_FOUND') {
  throw new Error('packed strict Workbench Remote did not delegate to the root Service')
}
const missingFindingList = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'listFindings',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
      limit: 50,
    },
  },
})
const missingFinding = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getFinding',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
      assessmentRevision: 1,
      recordId: 'finding-${'0'.repeat(64)}',
      recordRevision: 1,
    },
  },
})
const missingEvidence = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'getEvidenceView',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
      assessmentRevision: 1,
      context: {
        kind: 'finding',
        recordId: 'finding-${'0'.repeat(64)}',
        recordRevision: 1,
      },
      evidenceArtifactId: 'evidence/missing',
      evidenceDigest: {
        schemaVersion: 1,
        algorithm: 'sha256',
        mediaType: 'application/vnd.dsh.canonical-json',
        byteLength: 1,
        canonicalization: 'dsh-canonical-json-v1',
        value: '${'0'.repeat(64)}',
      },
      purpose: 'FINDING_TRIAGE',
      viewProfileId: 'security/evidence-view/metadata-only-v1',
    },
  },
})
const missingDisclosure = await ctx.typertGateway.invoke({
  namespace: 'securityAssuranceWorkbench',
  method: 'discloseEvidence',
  args: {
    securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
    request: {
      schemaVersion: 1,
      assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
      assessmentRevision: 1,
      context: {
        kind: 'finding',
        recordId: 'finding-${'0'.repeat(64)}',
        recordRevision: 1,
      },
      evidenceArtifactId: 'evidence/missing',
      evidenceDigest: {
        schemaVersion: 1,
        algorithm: 'sha256',
        mediaType: 'application/vnd.dsh.canonical-json',
        byteLength: 1,
        canonicalization: 'dsh-canonical-json-v1',
        value: '${'0'.repeat(64)}',
      },
      purpose: 'VALIDATION_REVIEW',
      viewProfileId: 'security/evidence-view/bounded-json-v1',
    },
  },
})
let boundedEvidenceRejected = false
try {
  await ctx.typertGateway.invoke({
    namespace: 'securityAssuranceWorkbench',
    method: 'getEvidenceView',
    args: {
      securityAssuranceWorkbenchContextId: 'packed-workbench-context-v1',
      request: {
        schemaVersion: 1,
        assessmentId: 'asm-00000000-0000-0000-0000-000000000000',
        assessmentRevision: 1,
        context: {
          kind: 'finding',
          recordId: 'finding-${'0'.repeat(64)}',
          recordRevision: 1,
        },
        evidenceArtifactId: 'evidence/missing',
        evidenceDigest: {
          schemaVersion: 1,
          algorithm: 'sha256',
          mediaType: 'application/vnd.dsh.canonical-json',
          byteLength: 1,
          canonicalization: 'dsh-canonical-json-v1',
          value: '${'0'.repeat(64)}',
        },
        purpose: 'VALIDATION_REVIEW',
        viewProfileId: 'security/evidence-view/bounded-json-v1',
      },
    },
  })
} catch (error) {
  boundedEvidenceRejected = error?.code === 'input-invalid'
}
if (
  missingFindingList?.ok !== false
  || missingFindingList.error?.code !== 'NOT_FOUND'
  || missingFinding?.ok !== false
  || missingFinding.error?.code !== 'NOT_FOUND'
  || missingEvidence?.ok !== false
  || missingEvidence.error?.code !== 'NOT_FOUND'
  || missingDisclosure?.ok !== false
  || missingDisclosure.error?.code !== 'NOT_FOUND'
  || !boundedEvidenceRejected
) {
  throw new Error('packed strict Workbench Remote did not expose separate metadata and disclosure Evidence queries')
}
await workbenchFiber.dispose()
if (ctx.typert.lookups.get('securityAssuranceWorkbenchContext') !== undefined) {
  throw new Error('packed Workbench Remote did not withdraw its authority lookup')
}
await gatewayFiber.dispose()
await disposeTypertContribution()
const repositoryConfig = {
  repositories: [{
    schemaVersion: 1,
    bindingId: 'packed-mission-repository',
    idempotencyKey: 'packed-host-repository-provider:v1',
    root: ${JSON.stringify(repositoryRoot)},
    displayName: 'Packed Mission Repository',
    bindings: {
      policyId: 'security/node-package-lifecycle',
      assessmentProfileId: 'security/standard',
      evidenceProtectionId: 'evidence/local-protected',
      dataEgressPolicyId: 'egress/deny-by-default',
      platform: ${JSON.stringify(process.platform)},
      deliveryDestinationIds: ['delivery/local-audit'],
    },
  }, {
    schemaVersion: 1,
    bindingId: 'packed-failed-repository',
    idempotencyKey: 'packed-host-repository-provider:failed:v1',
    root: ${JSON.stringify(failedRepositoryRoot)},
    displayName: 'Packed Failed Repository',
    bindings: {
      policyId: 'security/node-package-lifecycle',
      assessmentProfileId: 'security/standard',
      evidenceProtectionId: 'evidence/local-protected',
      dataEgressPolicyId: 'egress/deny-by-default',
      platform: ${JSON.stringify(process.platform)},
      deliveryDestinationIds: [],
    },
  }, {
    schemaVersion: 1,
    bindingId: 'packed-indeterminate-repository',
    idempotencyKey: 'packed-host-repository-provider:indeterminate:v1',
    root: ${JSON.stringify(indeterminateRepositoryRoot)},
    displayName: 'Packed Indeterminate Repository',
    bindings: {
      policyId: 'security/node-package-lifecycle',
      assessmentProfileId: 'security/standard',
      evidenceProtectionId: 'evidence/local-protected',
      dataEgressPolicyId: 'egress/deny-by-default',
      platform: ${JSON.stringify(process.platform)},
      deliveryDestinationIds: [],
    },
  }],
}
const hostFiber = ctx.plugin(hostRepositories.default, repositoryConfig)
await hostFiber
const firstBinding = await ctx.securityAssuranceHostRepositories.resolve('packed-mission-repository')
const failedBinding = await ctx.securityAssuranceHostRepositories.resolve('packed-failed-repository')
const indeterminateBinding = await ctx.securityAssuranceHostRepositories.resolve(
  'packed-indeterminate-repository',
)
if (!/^repo-[0-9a-f-]{36}$/.test(firstBinding?.repositoryId ?? '')) {
  throw new Error('Host Repository Provider did not expose a path-free Repository binding')
}
if (JSON.stringify(firstBinding).includes(${JSON.stringify(repositoryRoot)})) {
  throw new Error('Host Repository Provider exposed its configured root')
}
if (!/^repo-[0-9a-f-]{36}$/.test(failedBinding?.repositoryId ?? '')) {
  throw new Error('Host Repository Provider did not expose the failed Repository binding')
}
if (!/^repo-[0-9a-f-]{36}$/.test(indeterminateBinding?.repositoryId ?? '')) {
  throw new Error('Host Repository Provider did not expose the indeterminate Repository binding')
}
const modelSession = Session.create(SessionId('packed-security-model-session'))
const packedModelAgent = {
  id: modelSession.id,
  options: {},
  session: modelSession,
  inbox: new Inbox(modelSession, { inserted() {}, discarded() {}, claimed() {} }),
  get status() { return 'running' },
  ctx: new Context(),
  send() {},
  followup() {},
  steer: () => ({ outcome: Promise.resolve({ status: 'rejected' }) }),
  inject(input) { this.inbox.append('next-step', input) },
  cancel() {},
  runMaintenance: task => task(new AbortController().signal),
  whenIdle: () => Promise.resolve(),
}
const disposePackedModelAgent = ctx.agents.register(packedModelAgent)
let packedModelTurnOpen = false
let packedModelCallSequence = 0
const packedToolValue = (name, result) => {
  if (result.isError || typeof result.value !== 'object' || result.value === null) {
    throw new Error(name + ' failed: ' + (result.error?.info?.code ?? result.error?.message ?? 'invalid result'))
  }
  const rendered = result.content[0]
  if (rendered?.type !== 'text' || JSON.stringify(JSON.parse(rendered.text)) !== JSON.stringify(result.value)) {
    throw new Error(name + ' did not render its canonical structured value')
  }
  return result.value
}
const executePackedModelTool = (name, args) => ctx.agents.withInitiator(
  packedModelAgent,
  () => ctx.tools.execute({
    callId: 'packed-security-live-' + String(++packedModelCallSequence),
    name,
    arguments: args,
    signal: new AbortController().signal,
    agent: packedModelAgent,
  }),
)
try {
  packedModelAgent.inbox.append('next-turn', createUserMessage({
    content: [{ type: 'text', text: 'Run the packed Security Assessment lifecycle.' }],
    source: { kind: 'user' },
  }))
  const admitted = packedModelAgent.inbox.claim('next-turn', 1)
  modelSession.append('turn/start', { turn: 1 })
  packedModelTurnOpen = true
  for (const message of admitted) modelSession.append('user/message', message, { surfaceOp: 'append' })

  const packedStart = packedToolValue('security_assessment_start', await executePackedModelTool(
    'security_assessment_start',
    {
      idempotency_key: 'packed-security-live-start-v1',
      repository_id: firstBinding.repositoryId,
      subject: { kind: 'workspace_snapshot' },
      assessment_mode: 'REPOSITORY',
      assessment_profile_id: 'security/standard',
      target: { kind: 'repository' },
      requested_stronger_control_ids: [],
    },
  ))
  if (
    packedStart.operation !== 'start_assessment'
    || packedStart.state !== 'CREATED'
    || packedStart.assessmentRevision !== 1
    || !/^asm-[0-9a-f-]{36}$/.test(packedStart.assessmentId ?? '')
    || JSON.stringify(Object.keys(packedStart).sort()) !== JSON.stringify([
      'assessmentId',
      'assessmentRevision',
      'idempotencyKey',
      'operation',
      'schemaVersion',
      'state',
    ])
  ) {
    throw new Error('packed start tool did not return its bounded canonical receipt')
  }

  let packedStatus
  for (let attempt = 0; attempt < 50; attempt += 1) {
    packedStatus = packedToolValue('security_assessment_status', await executePackedModelTool(
      'security_assessment_status',
      { assessment_id: packedStart.assessmentId },
    ))
    if (packedStatus.state === 'SEALED') break
    if (packedStatus.state === 'BLOCKED' || packedStatus.state === 'CANCELED') {
      throw new Error('packed assessment reached unexpected state ' + packedStatus.state)
    }
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  if (
    packedStatus?.state !== 'SEALED'
    || packedStatus.verdict !== 'SATISFIED'
    || JSON.stringify(Object.keys(packedStatus).sort()) !== JSON.stringify([
      'assessmentId',
      'assessmentRevision',
      'coverage',
      'schemaVersion',
      'state',
      'verdict',
    ])
  ) {
    throw new Error('packed status tool did not reach a bounded SEALED result')
  }

  const packedFindings = packedToolValue('security_assessment_findings', await executePackedModelTool(
    'security_assessment_findings',
    { assessment_id: packedStart.assessmentId, limit: 20 },
  ))
  if (
    !Array.isArray(packedFindings.findings)
    || packedFindings.findings.length !== 0
    || packedFindings.nextCursor !== null
    || JSON.stringify(Object.keys(packedFindings).sort()) !== JSON.stringify([
      'assessmentId',
      'assessmentRevision',
      'findings',
      'nextCursor',
      'schemaVersion',
    ])
  ) {
    throw new Error('packed findings tool did not return its bounded empty page')
  }

  const packedExportArgs = {
    assessment_id: packedStart.assessmentId,
    expected_assessment_revision: packedStatus.assessmentRevision,
    idempotency_key: 'packed-security-live-export-v1',
    export_profile_id: 'security/export/internal-json-v1',
    delivery_destination_id: 'delivery/local-audit',
  }
  const packedExport = packedToolValue('security_assessment_export', await executePackedModelTool(
    'security_assessment_export',
    packedExportArgs,
  ))
  const packedExportReplay = packedToolValue('security_assessment_export replay', await executePackedModelTool(
    'security_assessment_export',
    packedExportArgs,
  ))
  if (
    packedExport.operation !== 'request_export'
    || packedExport.acceptedState !== 'PENDING'
    || packedExport.assessmentId !== packedStart.assessmentId
    || packedExport.assessmentRevision !== packedStatus.assessmentRevision
    || !/^export-[0-9a-f]{64}$/.test(packedExport.exportId ?? '')
    || JSON.stringify(Object.keys(packedExport).sort()) !== JSON.stringify([
      'acceptedState',
      'assessmentId',
      'assessmentRevision',
      'exportId',
      'idempotencyKey',
      'operation',
      'schemaVersion',
    ])
    || JSON.stringify(packedExportReplay) !== JSON.stringify(packedExport)
  ) {
    throw new Error('packed export tool did not return and replay its bounded PENDING receipt')
  }
  const packedModelDisclosure = JSON.stringify({
    start: packedStart,
    status: packedStatus,
    findings: packedFindings,
    export: packedExport,
  })
  for (const forbidden of [
    ${JSON.stringify(repositoryRoot)},
    firstBinding.repositoryId,
    'delivery/local-audit',
    'security/export/internal-json-v1',
    'principalId',
    'permissions',
    'artifact',
    'digest',
    'download',
  ]) {
    if (packedModelDisclosure.includes(forbidden)) {
      throw new Error('packed model tool lifecycle disclosed ' + forbidden)
    }
  }
} finally {
  if (packedModelTurnOpen) {
    modelSession.append('turn/end', { turn: 1, reason: { kind: 'completed' } })
  }
  disposePackedModelAgent()
}
await hostFiber.dispose()
if (ctx.reflect.get('securityAssuranceHostRepositories') !== undefined) {
  throw new Error('Host Repository Provider disposal did not remove its Service')
}
const restartedHostFiber = ctx.plugin(hostRepositories.default, repositoryConfig)
await restartedHostFiber
const restartedBinding = await ctx.securityAssuranceHostRepositories.resolve('packed-mission-repository')
const restartedFailedBinding = await ctx.securityAssuranceHostRepositories.resolve('packed-failed-repository')
const restartedIndeterminateBinding = await ctx.securityAssuranceHostRepositories.resolve(
  'packed-indeterminate-repository',
)
if (restartedBinding?.repositoryId !== firstBinding.repositoryId) {
  throw new Error('Host Repository Provider restart did not preserve the registered Repository')
}
if (restartedFailedBinding?.repositoryId !== failedBinding.repositoryId) {
  throw new Error('Host Repository Provider restart did not preserve the failed Repository')
}
if (restartedIndeterminateBinding?.repositoryId !== indeterminateBinding.repositoryId) {
  throw new Error('Host Repository Provider restart did not preserve the indeterminate Repository')
}
await restartedHostFiber.dispose()
await modelToolsFiber.dispose()
if (
  ctx.tools.get('security_assessment_start') !== undefined
  || ctx.tools.get('security_assessment_status') !== undefined
  || ctx.tools.get('security_assessment_findings') !== undefined
  || ctx.tools.get('security_assessment_resume') !== undefined
  || ctx.tools.get('security_assessment_cancel') !== undefined
  || ctx.tools.get('security_assessment_export') !== undefined
) {
  throw new Error('packed model Tool entry did not withdraw its registered tools')
}
await fiber.dispose()
await typertFiber.dispose()
await toolRuntimeFiber.dispose()
await agentFiber.dispose()
await systemPromptFiber.dispose()
if (ctx.reflect.get('securityAssurance') !== undefined) {
  throw new Error('Fiber disposal did not remove securityAssurance')
}
process.stdout.write(JSON.stringify({
  packedImport: 'PASS',
  invariantEntry: 'PASS',
  analyzerContract: 'PASS',
  conformanceContract: 'PASS',
  conformanceScenarios: 'PASS',
  evaluationMetrics: 'PASS',
  modelTools: 'PASS',
  modelToolLiveSession: 'PASS',
  lifecycle: 'PASS',
  hostRepositoryProvider: 'PASS',
  workbenchRemote: 'PASS',
  workbenchClient: 'PASS',
  repositoryId: firstBinding.repositoryId,
  failedRepositoryId: failedBinding.repositoryId,
  indeterminateRepositoryId: indeterminateBinding.repositoryId,
}))
`, 'utf8')

  const probe = await execute(process.execPath, [probePath], {
    cwd: consumerRoot,
    windowsHide: true,
  })
  const result = JSON.parse(probe.stdout)
  if (
    result.packedImport !== 'PASS'
    || result.invariantEntry !== 'PASS'
    || result.analyzerContract !== 'PASS'
    || result.conformanceContract !== 'PASS'
    || result.conformanceScenarios !== 'PASS'
    || result.evaluationMetrics !== 'PASS'
    || result.modelTools !== 'PASS'
    || result.modelToolLiveSession !== 'PASS'
    || result.lifecycle !== 'PASS'
    || result.workbenchRemote !== 'PASS'
    || result.workbenchClient !== 'PASS'
  ) {
    throw new Error('packed smoke probe returned an invalid result')
  }

  await executeNpm([
    '--cache', npmCache,
    'install',
    pathToFileURL(controlPlaneTarball).href,
    '--ignore-scripts',
    '--no-audit',
    '--no-fund',
    '--legacy-peer-deps',
  ], {
    cwd: consumerRoot,
    windowsHide: true,
  })
  const adapterProbePath = join(consumerRoot, 'adapter-probe.mjs')
  await writeFile(adapterProbePath, `
const adapter = await import('dsh-security-assurance/control-plane-provider')
if (adapter.SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId !== 'dsh/security-assurance') {
  throw new Error('packed Control Plane Provider descriptor is invalid')
}
const { Context } = await import('@deepseek-ai/cordis')
const importContext = new Context()
if (importContext.reflect.get('securityAssurance') !== undefined
  || importContext.reflect.get('engineeringControlPlane') !== undefined) {
  throw new Error('Control Plane Provider import activated a Service')
}
const SecurityAssuranceService = (await import('dsh-security-assurance')).default
const EngineeringControlPlane = (await import('dsh-engineering-control-plane')).default
const engineeringTools = await import('dsh-engineering-control-plane/tools')
const engineeringClient = await import('dsh-engineering-control-plane/projection')
const engineeringInvariant = await import('dsh-engineering-control-plane/invariant')
const { sealAssuranceSubmissionV1 } = await import('dsh-engineering-control-plane/assurance-provider')
if (
  engineeringTools.name !== 'engineering-control-plane-tools'
  || engineeringClient.name !== 'engineering-control-plane-client'
  || engineeringInvariant.name !== 'engineering-control-plane-invariant'
) {
  throw new Error('packed Control Plane public exports are incomplete')
}
const conformance = await import('dsh-security-assurance/conformance')
const providerConformanceFixture = conformance.createAssuranceProviderConformanceFixtureV1()
const providerFailureReport = await conformance.runAssuranceProviderContractSuiteV1(
  providerConformanceFixture,
  async () => { throw new Error('credential=packed-secret-sentinel') },
)
if (providerFailureReport.passed || JSON.stringify(providerFailureReport).includes('packed-secret-sentinel')) {
  throw new Error('packed Provider conformance did not redact Adapter failure')
}
if (typeof await conformance.createReferenceAssuranceProviderFactoryV1('SATISFIED') !== 'function') {
  throw new Error('packed Reference Assurance Provider Factory is unavailable')
}
const SubagentRuntime = (await import('@deepseek-ai/dsh-subagent')).default
const LocalSubprocessRuntime = (await import('@deepseek-ai/dsh-subprocess-local')).default

const outputs = {
  planner: {
    schemaVersion: 1,
    outcome: 'planned',
    summary: 'Run the packed dual-plugin fixture.',
    steps: [{ id: 'step-1', objective: 'Assess the fixture', acceptanceSignals: ['gate closes'] }],
    risks: ['security'],
    verificationFocus: ['functional', 'negative', 'regression', 'security'],
  },
  developer: {
    schemaVersion: 1,
    outcome: 'implemented',
    summary: 'No repository mutation is required.',
    changedAreas: [],
    notes: [],
  },
  tester: {
    schemaVersion: 1,
    outcome: 'assessed',
    summary: 'Packed Host verification completed.',
    findings: [],
  },
  reviewer: {
    schemaVersion: 1,
    outcome: 'reviewed',
    summary: 'No blocking engineering finding remains.',
    findings: [],
  },
}
// Control Plane Design Protocol passes (CP ADR 0096) close without a user decision.
const designOutputs = {
  design: {
    schemaVersion: 1,
    outcome: 'design_ready',
    summary: 'The packed fixture leaves no user choice open.',
    decisions: [],
    plannerChoices: [],
    observations: [],
  },
  'design-completeness': {
    schemaVersion: 1,
    outcome: 'complete',
    summary: 'The packed fixture design is complete.',
    decisions: [],
    findings: [],
  },
}
function scriptedOutput(label) {
  const [role, assignment] = (label ?? '').split(' · ')
  if (typeof role !== 'string' || !Object.hasOwn(outputs, role)) return undefined
  const design = typeof assignment === 'string' && Object.hasOwn(designOutputs, assignment)
  return { role, structured: design ? designOutputs[assignment] : outputs[role] }
}
const notApplicable = { mode: 'not_applicable', reason: 'Not required by packed integration.' }
const malformedDescriptor = {
  schemaVersion: 1,
  providerId: 'fixture/packed-malformed-provider',
  providerVersion: '1.0.0-fixture.1',
}

function sealedReferenceSubmission(context, descriptor) {
  const evidence = [{
    artifactId: 'packed-reference-evidence-1',
    schemaId: 'fixture/provider-evidence',
    schemaVersion: 1,
    value: { check: 'fixture/check', outcome: 'passed' },
  }]
  const artifact = (artifactId, schemaId, value) => ({
    artifactId,
    schemaId,
    schemaVersion: 1,
    value,
  })
  const draft = {
    schemaVersion: 1,
    binding: {
      invocationId: context.invocationId,
      missionId: context.missionId,
      attempt: context.attempt,
      provider: descriptor,
      subject: context.subject,
      effectivePolicyDigest: context.effectivePolicyDigest,
    },
    externalAssessment: {
      state: 'sealed',
      assessmentId: 'packed-reference-assessment-1',
      claimedOutcome: 'satisfied',
    },
    providerComposition: artifact(
      'packed-reference-composition-1',
      'dsh/assurance-provider-composition',
      {
        schemaVersion: 1,
        provider: descriptor,
        components: [{ componentId: 'fixture/packed-reference', componentVersion: '1.0.0' }],
      },
    ),
    providerPolicy: artifact(
      'packed-reference-policy-1',
      'dsh/assurance-provider-policy',
      { schemaVersion: 1, effectivePolicyDigest: context.effectivePolicyDigest },
    ),
    coverage: artifact(
      'packed-reference-coverage-1',
      'dsh/assurance-provider-coverage',
      {
        schemaVersion: 1,
        status: 'complete',
        dimensions: [{ dimensionId: 'fixture/check', status: 'covered' }],
      },
    ),
    provenance: artifact(
      'packed-reference-provenance-1',
      'dsh/assurance-provider-provenance',
      {
        schemaVersion: 1,
        assessor: { kind: 'machine_provider', provider: descriptor },
      },
    ),
    evidence,
  }
  const sourceSeal = evidenceDigests => artifact(
    'packed-reference-source-seal-1',
    'dsh/assurance-provider-source-seal',
    {
      schemaVersion: 1,
      state: 'sealed',
      subject: context.subject,
      evidenceDigests,
    },
  )
  const provisional = sealAssuranceSubmissionV1({ ...draft, sourceSeal: sourceSeal([]) })
  return sealAssuranceSubmissionV1({
    ...draft,
    sourceSeal: sourceSeal(provisional.payload.evidence.map(item => item.digest.value)),
  })
}

function registerScriptedProvider(ctx, prefix) {
  let sequence = 0
  return ctx.subagents.registerProvider({
    name: 'spawn',
    capabilities: { outputSchema: true, depthLimit: true, toolFilter: true, persona: true },
    inheritsParentContext: false,
    async start(request) {
      const scripted = scriptedOutput(request.label)
      if (scripted === undefined) {
        throw new Error('Packed scripted Provider received an unknown Role')
      }
      return {
        id: prefix + '-' + (++sequence),
        localAgent: undefined,
        result: Promise.resolve({ output: [], structured: scripted.structured, stopReason: 'completed' }),
        dispose: () => Promise.resolve(),
      }
    },
  })
}

function registerPausableDeveloperProvider(ctx, prefix) {
  let sequence = 0
  let notifyDeveloperStarted
  let releaseDeveloperResult
  const developerStarted = new Promise(resolve => { notifyDeveloperStarted = resolve })
  const developerReleased = new Promise(resolve => { releaseDeveloperResult = resolve })
  const dispose = ctx.subagents.registerProvider({
    name: 'spawn',
    capabilities: { outputSchema: true, depthLimit: true, toolFilter: true, persona: true },
    inheritsParentContext: false,
    async start(request) {
      const scripted = scriptedOutput(request.label)
      if (scripted === undefined) {
        throw new Error('Packed pausable Provider received an unknown Role')
      }
      const { role } = scripted
      if (role === 'developer') notifyDeveloperStarted()
      const complete = () => ({ output: [], structured: scripted.structured, stopReason: 'completed' })
      return {
        id: prefix + '-' + (++sequence),
        localAgent: undefined,
        result: role === 'developer' ? developerReleased.then(complete) : Promise.resolve(complete()),
        dispose: () => Promise.resolve(),
      }
    },
  })
  return {
    dispose,
    developerStarted,
    releaseDeveloper: () => releaseDeveloperResult(),
  }
}

function controlPlaneConfig(dshHome, activation, repository = {
  root: ${JSON.stringify(repositoryRoot)},
  repositoryId: ${JSON.stringify(result.repositoryId)},
}) {
  return {
    dshHome,
    subagentProvider: 'spawn',
    maxSubagentDepth: 1,
    rolePolicies: {
      planner: { allowTools: [], denyTools: [] },
      developer: { allowTools: [], denyTools: [] },
      tester: { allowTools: [], denyTools: [] },
      reviewer: { allowTools: [], denyTools: [] },
    },
    repositories: [{
      root: repository.root,
      verificationProfile: 'packed-integration',
      assuranceProviders: [{
        providerId: adapter.SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerId,
        providerVersion: adapter.SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR.providerVersion,
        activation,
        configuration: { repositoryId: repository.repositoryId },
      }],
    }],
    verificationProfiles: [{
      name: 'packed-integration',
      categories: {
        functional: notApplicable,
        negative: notApplicable,
        regression: notApplicable,
        security: notApplicable,
      },
    }],
  }
}

function referenceControlPlaneConfig(dshHome, descriptor) {
  const config = controlPlaneConfig(dshHome, 'required')
  return {
    ...config,
    repositories: [{
      ...config.repositories[0],
      assuranceProviders: [{
        providerId: descriptor.providerId,
        providerVersion: descriptor.providerVersion,
        activation: 'required',
      }],
    }],
  }
}

async function waitForTerminalMission(ctx, agent, missionId) {
  const deadline = Date.now() + 20000
  let snapshot = await ctx.engineeringControlPlane.status(
    agent,
    missionId,
    new AbortController().signal,
  )
  while (!['APPROVED', 'REWORK_REQUIRED', 'BLOCKED', 'CANCELLED'].includes(snapshot.status)) {
    if (Date.now() >= deadline) throw new Error('Packed Mission did not settle')
    await new Promise(resolve => setTimeout(resolve, 20))
    snapshot = await ctx.engineeringControlPlane.status(
      agent,
      missionId,
      new AbortController().signal,
    )
  }
  return snapshot
}

async function waitForProviderInvocationState(ctx, agent, missionId, states) {
  const deadline = Date.now() + 20000
  let observed = []
  while (Date.now() < deadline) {
    const snapshot = await ctx.engineeringControlPlane.status(
      agent,
      missionId,
      new AbortController().signal,
    )
    observed = (snapshot.assuranceProviderInvocations ?? []).map(item => item.state)
    if (observed.some(state => states.includes(state))) return snapshot
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  throw new Error('Packed Provider invocation did not reach ' + states.join(' or ')
    + '; observed ' + observed.join(', '))
}

async function runUnavailablePolicy(activation, dshHome) {
  const ctx = new Context()
  const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
  const subagentFiber = await ctx.plugin(SubagentRuntime)
  const disposeProvider = registerScriptedProvider(ctx, 'packed-' + activation)
  const controlPlaneFiber = await ctx.plugin(
    EngineeringControlPlane,
    controlPlaneConfig(dshHome, activation),
  )
  await ctx.engineeringControlPlane.whenReady()
  try {
    const agent = {
      id: 'packed-' + activation + '-agent',
      session: { header: { cwd: ${JSON.stringify(repositoryRoot)} } },
    }
    if (activation === 'required') {
      let rejected = false
      try {
        await ctx.engineeringControlPlane.start(agent, {
          idempotencyKey: 'packed-required-absent:start:1',
          objective: 'Reject a missing required Security Provider',
        }, new AbortController().signal)
      } catch (error) {
        rejected = String(error).includes('Required Assurance Provider')
      }
      if (!rejected) throw new Error('Missing required packed Provider did not fail closed')
      return
    }
    const receipt = await ctx.engineeringControlPlane.start(agent, {
      idempotencyKey: 'packed-' + activation + ':start:1',
      objective: 'Run without an unselected Security Provider',
    }, new AbortController().signal)
    const snapshot = await waitForTerminalMission(ctx, agent, receipt.missionId)
    if (snapshot.status !== 'APPROVED' || snapshot.assuranceProviderInvocations?.length !== 0) {
      throw new Error('Packed ' + activation + ' policy did not remain standalone')
    }
  } finally {
    await controlPlaneFiber.dispose()
    disposeProvider()
    await subagentFiber.dispose()
    await subprocessFiber.dispose()
  }
}

await runUnavailablePolicy('disabled', ${JSON.stringify(join(temporaryRoot, 'disabled-home'))})
await runUnavailablePolicy('when-available', ${JSON.stringify(join(temporaryRoot, 'when-available-home'))})
await runUnavailablePolicy('required', ${JSON.stringify(join(temporaryRoot, 'required-absent-home'))})

const ctx = new Context()
const subprocessFiber = await ctx.plugin(LocalSubprocessRuntime)
const subagentFiber = await ctx.plugin(SubagentRuntime)
const disposeProvider = registerScriptedProvider(ctx, 'packed-integrated')
const securityFiber = await ctx.plugin(SecurityAssuranceService, { dshHome: ${JSON.stringify(securityHome)} })
await ctx.securityAssurance.whenReady()
const controlPlaneFiber = await ctx.plugin(
  EngineeringControlPlane,
  controlPlaneConfig(${JSON.stringify(securityHome)}, 'required'),
)
await ctx.engineeringControlPlane.whenReady()
const adapterFiber = await ctx.plugin(adapter.default)
let adapterDisposed = false
let approvedMissionId
try {
  const agent = {
    id: 'packed-integration-agent',
    session: { header: { cwd: ${JSON.stringify(repositoryRoot)} } },
  }
  const receipt = await ctx.engineeringControlPlane.start(agent, {
    idempotencyKey: 'packed-integration:start:1',
    objective: 'Prove packed Security Assurance and Control Plane integration',
  }, new AbortController().signal)
  const snapshot = await waitForTerminalMission(ctx, agent, receipt.missionId)
  if (snapshot.status !== 'APPROVED' || snapshot.gate?.kind !== 'approved') {
    throw new Error('Packed required Security Provider did not approve the safe fixture: '
      + JSON.stringify({ status: snapshot.status, gate: snapshot.gate, results: snapshot.assuranceResults }))
  }
  if (snapshot.assuranceResults?.[0]?.outcome !== 'satisfied') {
    throw new Error('Packed required Security Submission was not imported as satisfied assurance')
  }
  approvedMissionId = receipt.missionId
  await adapterFiber.dispose()
  adapterDisposed = true
  const preserved = await ctx.engineeringControlPlane.status(
    agent,
    receipt.missionId,
    new AbortController().signal,
  )
  if (preserved.status !== 'APPROVED') {
    throw new Error('Adapter unload changed an already approved Mission')
  }
  let rejected = false
  try {
    await ctx.engineeringControlPlane.start(agent, {
      idempotencyKey: 'packed-integration:after-adapter-unload:1',
      objective: 'Reject new work after the required Adapter unloads',
    }, new AbortController().signal)
  } catch (error) {
    rejected = String(error).includes('Required Assurance Provider')
  }
  if (!rejected) throw new Error('Adapter unload did not remove its Provider registration')
} finally {
  if (!adapterDisposed) await adapterFiber.dispose()
  await controlPlaneFiber.dispose()
  await securityFiber.dispose()
  disposeProvider()
  await subagentFiber.dispose()
  await subprocessFiber.dispose()
}
if (approvedMissionId === undefined) throw new Error('Packed integrated Mission identity was not recorded')

const failedContext = new Context()
const failedSubprocessFiber = await failedContext.plugin(LocalSubprocessRuntime)
const failedSubagentFiber = await failedContext.plugin(SubagentRuntime)
const disposeFailedProvider = registerScriptedProvider(failedContext, 'packed-failed')
const failedSecurityFiber = await failedContext.plugin(
  SecurityAssuranceService,
  { dshHome: ${JSON.stringify(securityHome)} },
)
await failedContext.securityAssurance.whenReady()
const failedControlPlaneFiber = await failedContext.plugin(
  EngineeringControlPlane,
  controlPlaneConfig(${JSON.stringify(join(temporaryRoot, 'failed-home'))}, 'required', {
    root: ${JSON.stringify(failedRepositoryRoot)},
    repositoryId: ${JSON.stringify(result.failedRepositoryId)},
  }),
)
await failedContext.engineeringControlPlane.whenReady()
const failedAdapterFiber = await failedContext.plugin(adapter.default)
try {
  const failedAgent = {
    id: 'packed-failed-agent',
    session: { header: { cwd: ${JSON.stringify(failedRepositoryRoot)} } },
  }
  const failedReceipt = await failedContext.engineeringControlPlane.start(failedAgent, {
    idempotencyKey: 'packed-failed:start:1',
    objective: 'Reject a package install lifecycle script through the real packed Security Provider',
  }, new AbortController().signal)
  const failedSnapshot = await waitForTerminalMission(
    failedContext,
    failedAgent,
    failedReceipt.missionId,
  )
  if (failedSnapshot.status !== 'REWORK_REQUIRED'
    || failedSnapshot.gate?.kind !== 'rework_required'
    || failedSnapshot.assuranceResults?.[0]?.outcome !== 'failed'
    || failedSnapshot.gate.reasons?.[0]?.code !== 'assurance_failed') {
    throw new Error('Packed failed Security verdict did not close the Control Plane Gate: '
      + JSON.stringify({
        status: failedSnapshot.status,
        gate: failedSnapshot.gate,
        results: failedSnapshot.assuranceResults,
      }))
  }
} finally {
  await failedAdapterFiber.dispose()
  await failedControlPlaneFiber.dispose()
  await failedSecurityFiber.dispose()
  disposeFailedProvider()
  await failedSubagentFiber.dispose()
  await failedSubprocessFiber.dispose()
}

const indeterminateContext = new Context()
const indeterminateSubprocessFiber = await indeterminateContext.plugin(LocalSubprocessRuntime)
const indeterminateSubagentFiber = await indeterminateContext.plugin(SubagentRuntime)
const disposeIndeterminateProvider = registerScriptedProvider(
  indeterminateContext,
  'packed-indeterminate',
)
const indeterminateSecurityFiber = await indeterminateContext.plugin(
  SecurityAssuranceService,
  { dshHome: ${JSON.stringify(securityHome)} },
)
await indeterminateContext.securityAssurance.whenReady()
const indeterminateControlPlaneFiber = await indeterminateContext.plugin(
  EngineeringControlPlane,
  controlPlaneConfig(${JSON.stringify(join(temporaryRoot, 'indeterminate-home'))}, 'required', {
    root: ${JSON.stringify(indeterminateRepositoryRoot)},
    repositoryId: ${JSON.stringify(result.indeterminateRepositoryId)},
  }),
)
await indeterminateContext.engineeringControlPlane.whenReady()
const indeterminateAdapterFiber = await indeterminateContext.plugin(adapter.default)
try {
  const indeterminateAgent = {
    id: 'packed-indeterminate-agent',
    session: { header: { cwd: ${JSON.stringify(indeterminateRepositoryRoot)} } },
  }
  const indeterminateReceipt = await indeterminateContext.engineeringControlPlane.start(
    indeterminateAgent,
    {
      idempotencyKey: 'packed-indeterminate:start:1',
      objective: 'Block when the real packed Security Provider cannot determine a verdict',
    },
    new AbortController().signal,
  )
  const indeterminateSnapshot = await waitForTerminalMission(
    indeterminateContext,
    indeterminateAgent,
    indeterminateReceipt.missionId,
  )
  if (indeterminateSnapshot.status !== 'BLOCKED'
    || indeterminateSnapshot.gate?.kind !== 'blocked'
    || indeterminateSnapshot.assuranceResults?.[0]?.outcome !== 'indeterminate'
    || indeterminateSnapshot.gate.reasons?.[0]?.code !== 'assurance_indeterminate') {
    throw new Error('Packed indeterminate Security verdict did not block the Control Plane Gate: '
      + JSON.stringify({
        status: indeterminateSnapshot.status,
        gate: indeterminateSnapshot.gate,
        results: indeterminateSnapshot.assuranceResults,
      }))
  }
} finally {
  await indeterminateAdapterFiber.dispose()
  await indeterminateControlPlaneFiber.dispose()
  await indeterminateSecurityFiber.dispose()
  disposeIndeterminateProvider()
  await indeterminateSubagentFiber.dispose()
  await indeterminateSubprocessFiber.dispose()
}

const malformedContext = new Context()
const malformedSubprocessFiber = await malformedContext.plugin(LocalSubprocessRuntime)
const malformedSubagentFiber = await malformedContext.plugin(SubagentRuntime)
const disposeMalformedRoleProvider = registerScriptedProvider(
  malformedContext,
  'packed-malformed',
)
const malformedControlPlaneFiber = await malformedContext.plugin(
  EngineeringControlPlane,
  referenceControlPlaneConfig(
    ${JSON.stringify(join(temporaryRoot, 'malformed-home'))},
    malformedDescriptor,
  ),
)
await malformedContext.engineeringControlPlane.whenReady()
const malformedContributorFiber = await malformedContext.plugin({
  name: 'packed-malformed-reference-provider',
  inject: ['engineeringControlPlane'],
  apply(contributorContext) {
    return contributorContext.engineeringControlPlane.registerAssuranceProvider(
      malformedDescriptor,
      descriptor => ({
        descriptor,
        async assess(context) {
          const candidate = JSON.parse(JSON.stringify(
            sealedReferenceSubmission(context, descriptor),
          ))
          candidate.payload.externalAssessment.claimedOutcome = 'failed'
          return { kind: 'sealed_submission', submission: candidate }
        },
      }),
    )
  },
})
try {
  const malformedAgent = {
    id: 'packed-malformed-agent',
    session: { header: { cwd: ${JSON.stringify(repositoryRoot)} } },
  }
  const malformedReceipt = await malformedContext.engineeringControlPlane.start(
    malformedAgent,
    {
      idempotencyKey: 'packed-malformed:start:1',
      objective: 'Reject a digest-tampered packed Provider Submission',
    },
    new AbortController().signal,
  )
  const malformedSnapshot = await waitForProviderInvocationState(
    malformedContext,
    malformedAgent,
    malformedReceipt.missionId,
    ['rejected'],
  )
  const malformedInvocation = malformedSnapshot.assuranceProviderInvocations?.[0]
  if (malformedInvocation?.state !== 'rejected'
    || malformedInvocation.failureCode !== 'digest_mismatch'
    || malformedSnapshot.evidence.records.some(
      record => record.kind === 'assurance-provider-submission',
    )) {
    throw new Error('Packed malformed Submission was not rejected before Evidence import: '
      + JSON.stringify({
        status: malformedSnapshot.status,
        invocation: malformedInvocation,
        evidence: malformedSnapshot.evidence.records,
      }))
  }
  const malformedTerminal = await waitForTerminalMission(
    malformedContext,
    malformedAgent,
    malformedReceipt.missionId,
  )
  if (malformedTerminal.status !== 'BLOCKED') {
    throw new Error('Packed malformed Submission did not fail the Mission closed')
  }
} finally {
  await malformedContributorFiber.dispose()
  await malformedControlPlaneFiber.dispose()
  disposeMalformedRoleProvider()
  await malformedSubagentFiber.dispose()
  await malformedSubprocessFiber.dispose()
}

const providerLossContext = new Context()
const providerLossSubprocessFiber = await providerLossContext.plugin(LocalSubprocessRuntime)
const providerLossSubagentFiber = await providerLossContext.plugin(SubagentRuntime)
const pausableRoleProvider = registerPausableDeveloperProvider(
  providerLossContext,
  'packed-provider-loss',
)
const providerLossSecurityFiber = await providerLossContext.plugin(
  SecurityAssuranceService,
  { dshHome: ${JSON.stringify(securityHome)} },
)
await providerLossContext.securityAssurance.whenReady()
const providerLossControlPlaneFiber = await providerLossContext.plugin(
  EngineeringControlPlane,
  controlPlaneConfig(${JSON.stringify(join(temporaryRoot, 'provider-loss-home'))}, 'required'),
)
await providerLossContext.engineeringControlPlane.whenReady()
const providerLossAdapterFiber = await providerLossContext.plugin(adapter.default)
let providerLossAdapterDisposed = false
let replacementContributorFiber
let replacementFactoryCalls = 0
let replacementAssessCalls = 0
const replacementDescriptor = {
  ...adapter.SECURITY_ASSURANCE_CONTROL_PLANE_DESCRIPTOR,
  providerVersion: '99.0.0-fixture.1',
}
replacementContributorFiber = await providerLossContext.plugin({
  name: 'packed-provider-loss-wrong-version',
  inject: ['engineeringControlPlane'],
  apply(contributorContext) {
    return contributorContext.engineeringControlPlane.registerAssuranceProvider(
      replacementDescriptor,
      descriptor => {
        replacementFactoryCalls++
        return {
          descriptor,
          async assess() {
            replacementAssessCalls++
            throw new Error('A different Provider version must never replace the frozen version')
          },
        }
      },
    )
  },
})
try {
  const providerLossAgent = {
    id: 'packed-provider-loss-agent',
    session: { header: { cwd: ${JSON.stringify(repositoryRoot)} } },
  }
  const providerLossReceipt = await providerLossContext.engineeringControlPlane.start(
    providerLossAgent,
    {
      idempotencyKey: 'packed-provider-loss:start:1',
      objective: 'Fail closed when the exact frozen Security Provider disappears mid-Attempt',
    },
    new AbortController().signal,
  )
  await Promise.race([
    pausableRoleProvider.developerStarted,
    new Promise((_, reject) => setTimeout(
      () => reject(new Error('Packed Developer did not reach the Provider-loss pause')),
      20000,
    )),
  ])
  const frozenSnapshot = await providerLossContext.engineeringControlPlane.status(
    providerLossAgent,
    providerLossReceipt.missionId,
    new AbortController().signal,
  )
  if (frozenSnapshot.assuranceProviderInvocations?.[0]?.state !== 'prepared') {
    throw new Error('Packed Security Provider was not frozen before Adapter disposal')
  }
  await providerLossAdapterFiber.dispose()
  providerLossAdapterDisposed = true
  pausableRoleProvider.releaseDeveloper()
  const unavailableSnapshot = await waitForProviderInvocationState(
    providerLossContext,
    providerLossAgent,
    providerLossReceipt.missionId,
    ['unavailable'],
  )
  const unavailableInvocation = unavailableSnapshot.assuranceProviderInvocations?.[0]
  if (unavailableInvocation?.state !== 'unavailable'
    || unavailableInvocation.failureCode !== 'registration_missing'
    || replacementFactoryCalls !== 0
    || replacementAssessCalls !== 0) {
    throw new Error('Packed frozen Provider loss was skipped or substituted: '
      + JSON.stringify({
        invocation: unavailableInvocation,
        replacementFactoryCalls,
        replacementAssessCalls,
      }))
  }
  const providerLossTerminal = await waitForTerminalMission(
    providerLossContext,
    providerLossAgent,
    providerLossReceipt.missionId,
  )
  if (providerLossTerminal.status !== 'BLOCKED'
    || providerLossTerminal.gate?.kind !== 'blocked'
    || providerLossTerminal.assuranceResults?.[0]?.outcome !== 'indeterminate'
    || providerLossTerminal.assuranceResults[0].reasonCodes?.[0] !== 'provider_unavailable'
    || providerLossTerminal.gate.reasons?.[0]?.code !== 'assurance_indeterminate') {
    throw new Error('Packed frozen Provider loss did not block the Gate: '
      + JSON.stringify({
        status: providerLossTerminal.status,
        gate: providerLossTerminal.gate,
        results: providerLossTerminal.assuranceResults,
      }))
  }
} finally {
  pausableRoleProvider.releaseDeveloper()
  if (replacementContributorFiber !== undefined) await replacementContributorFiber.dispose()
  if (!providerLossAdapterDisposed) await providerLossAdapterFiber.dispose()
  await providerLossControlPlaneFiber.dispose()
  await providerLossSecurityFiber.dispose()
  pausableRoleProvider.dispose()
  await providerLossSubagentFiber.dispose()
  await providerLossSubprocessFiber.dispose()
}

const restartedContext = new Context()
const restartedSubprocessFiber = await restartedContext.plugin(LocalSubprocessRuntime)
const restartedSubagentFiber = await restartedContext.plugin(SubagentRuntime)
const disposeRestartedProvider = registerScriptedProvider(restartedContext, 'packed-restarted')
const restartedSecurityFiber = await restartedContext.plugin(
  SecurityAssuranceService,
  { dshHome: ${JSON.stringify(securityHome)} },
)
await restartedContext.securityAssurance.whenReady()
const restartedControlPlaneFiber = await restartedContext.plugin(
  EngineeringControlPlane,
  controlPlaneConfig(${JSON.stringify(securityHome)}, 'required'),
)
await restartedContext.engineeringControlPlane.whenReady()
const restartedAdapterFiber = await restartedContext.plugin(adapter.default)
try {
  const restartedAgent = {
    id: 'packed-integration-agent',
    session: { header: { cwd: ${JSON.stringify(repositoryRoot)} } },
  }
  const recovered = await restartedContext.engineeringControlPlane.status(
    restartedAgent,
    approvedMissionId,
    new AbortController().signal,
  )
  if (recovered.status !== 'APPROVED' || recovered.assuranceResults?.[0]?.outcome !== 'satisfied') {
    throw new Error('Packed profile restart did not recover the approved dual-plugin Mission')
  }
  const restartedReceipt = await restartedContext.engineeringControlPlane.start(restartedAgent, {
    idempotencyKey: 'packed-integration:restart:1',
    objective: 'Prove the required Adapter works after full profile restart',
  }, new AbortController().signal)
  const restartedSnapshot = await waitForTerminalMission(
    restartedContext,
    restartedAgent,
    restartedReceipt.missionId,
  )
  if (restartedSnapshot.status !== 'APPROVED'
    || restartedSnapshot.assuranceResults?.[0]?.outcome !== 'satisfied') {
    throw new Error('Packed restarted required Security Provider did not approve the safe fixture')
  }
} finally {
  await restartedAdapterFiber.dispose()
  await restartedControlPlaneFiber.dispose()
  await restartedSecurityFiber.dispose()
  disposeRestartedProvider()
  await restartedSubagentFiber.dispose()
  await restartedSubprocessFiber.dispose()
}
process.stdout.write(JSON.stringify({
  adapterImport: 'PASS',
  sideEffectFree: 'PASS',
  controlPlanePublicExports: 'PASS',
  hostPolicyMatrix: 'PASS',
  requiredIntegration: 'PASS',
  failedGate: 'PASS',
  indeterminateGate: 'PASS',
  malformedSubmission: 'PASS',
  frozenProviderLoss: 'PASS',
  unloadAndRestart: 'PASS',
  conformanceProviderScenarios: 'PASS',
}))
`, 'utf8')
  const adapterProbe = await execute(process.execPath, [adapterProbePath], {
    cwd: consumerRoot,
    windowsHide: true,
  })
  const adapterResult = JSON.parse(adapterProbe.stdout)
  if (
    adapterResult.adapterImport !== 'PASS'
    || adapterResult.sideEffectFree !== 'PASS'
    || adapterResult.controlPlanePublicExports !== 'PASS'
    || adapterResult.conformanceProviderScenarios !== 'PASS'
  ) {
    throw new Error('packed Adapter smoke probe returned an invalid result')
  }

  const installedManifest = JSON.parse(await readFile(
    join(consumerRoot, 'node_modules', 'dsh-security-assurance', 'package.json'),
    'utf8',
  ))
  process.stdout.write(`${JSON.stringify({
    artifact: filename,
    controlPlaneArtifact: controlPlaneFilename,
    packageVersion: installedManifest.version,
    packedImport: result.packedImport,
    invariantEntry: result.invariantEntry,
    analyzerContract: result.analyzerContract,
    conformanceContract: result.conformanceContract,
    conformanceScenarios: result.conformanceScenarios,
    evaluationMetrics: result.evaluationMetrics,
    modelTools: result.modelTools,
    modelToolLiveSession: result.modelToolLiveSession,
    lifecycle: result.lifecycle,
    hostRepositoryProvider: result.hostRepositoryProvider,
    workbenchRemote: result.workbenchRemote,
    workbenchClient: result.workbenchClient,
    ...adapterResult,
  })}\n`)
} finally {
  await rm(temporaryRoot, { recursive: true, force: true })
}
