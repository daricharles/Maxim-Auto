import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Checkbox,
  Chip,
  Divider,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  TextField,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link as RouterLink } from 'react-router-dom';
import { CreateEngagementDialog } from '../components/engagements/EngagementDialogs';
import { PolicySettingsSection } from '../components/engagements/PolicySettingsSection';
import {
  IconAlertTriangle,
  IconCheck,
  IconInfoCircle,
  IconLock,
  IconPlus,
  IconRefresh,
  IconTargetScope,
} from '../components/Icons';
import { InlineAuthorizationDialog } from '../components/new-assessment/InlineAuthorizationDialog';
import { InlineTargetDialog } from '../components/new-assessment/InlineTargetDialog';
import {
  adapterToSlot,
  buildSlotToolConfig,
  computeWorkflowReadiness,
  explainPolicyReasonCode,
  libraryToolToSlot,
  MAX_WIZARD_TOOL_SLOTS,
  suggestAssessmentName,
  type SelectedToolSlot,
} from '../components/new-assessment/NewAssessmentWizardModel';
import { PageHeader } from '../components/PageHeader';
import { StatusBadge } from '../components/StatusBadge';
import {
  AssessmentIpcError,
  createAssessment,
  MAX_ASSESSMENT_DESCRIPTION_LEN,
  MAX_ASSESSMENT_NAME_LEN,
} from '../lib/assessmentsIpc';
import {
  getAssessmentStatusPresentation,
  getPolicyOutcomePresentation,
  loadAllEngagementsBounded,
  loadAllTargetsBounded,
} from '../lib/assessmentsModel';
import { tauriEngagementsIpcClient, type EngagementsIpcClient } from '../lib/engagementsIpc';
import {
  classifyAuthorizationValidity,
  formatUtcTimestamp,
  getEngagementStatusPresentation,
  getTargetTypePresentation,
} from '../lib/engagementsModel';
import { ExecutionIpcError, listExecutionAdapters } from '../lib/executionsIpc';
import {
  evaluateEngagementPolicy,
  listScopeExclusions,
  PolicySettingsIpcError,
} from '../lib/policySettingsIpc';
import { createAssessmentRun, type AssessmentRunDetailDto } from '../lib/runsIpc';
import { listTools, ToolsIpcError } from '../lib/toolsIpc';
import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import type {
  AssessmentDto,
  AuthorizationDto,
  CreateAuthorizationRequest,
  CreateEngagementRequest,
  CreateTargetRequest,
  EngagementDto,
  ExecutionAdapterListResponse,
  IpcError,
  PolicyDecisionDto,
  ScopeExclusionDto,
  TargetDto,
  ToolProfileDto,
} from '../types/ipc';

const WIZARD_STEPS = [
  { index: 0, title: 'Engagement & Target', subtitle: 'Choose or create scope anchor' },
  { index: 1, title: 'Authorization & Scope', subtitle: 'Verify approval & exclusions' },
  { index: 2, title: 'Security Tools', subtitle: 'Select adapters & check readiness' },
  { index: 3, title: 'Details & Options', subtitle: 'Configure name & tool options' },
  { index: 4, title: 'Review & Create', subtitle: 'Run Checkpoint A (no auto-scan)' },
] as const;

export interface NewAssessmentPageProps {
  engagementsClient?: EngagementsIpcClient;
}

function readinessTint(kind: ReturnType<typeof computeWorkflowReadiness>['kind']): CrystallineTint {
  switch (kind) {
    case 'ready':
      return 'mint';
    case 'awaiting_tools':
      return 'amber';
    case 'blocked':
      return 'red';
    case 'incomplete':
      return 'slate';
  }
}

export function NewAssessmentPage({
  engagementsClient = tauriEngagementsIpcClient,
}: NewAssessmentPageProps) {
  const [activeStep, setActiveStep] = useState(0);

  // Step 1: Engagements & Targets
  const [engagements, setEngagements] = useState<EngagementDto[]>([]);
  const [engagementsTotal, setEngagementsTotal] = useState(0);
  const [engagementsTruncated, setEngagementsTruncated] = useState(false);
  const [engagementsLoading, setEngagementsLoading] = useState(true);
  const [engagementsError, setEngagementsError] = useState<IpcError | null>(null);
  const [engagementsReloadNonce, setEngagementsReloadNonce] = useState(0);
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [targetsState, setTargetsState] = useState<{
    engagementId: string;
    items: TargetDto[];
    total: number;
    truncated: boolean;
    error: IpcError | null;
  }>({ engagementId: '', items: [], total: 0, truncated: false, error: null });
  const [targetsReloadNonce, setTargetsReloadNonce] = useState(0);
  const [selectedTargetState, setSelectedTargetState] = useState<{
    engagementId: string;
    targetId: string;
  }>({ engagementId: '', targetId: '' });

  const [createEngagementOpen, setCreateEngagementOpen] = useState(false);
  const [isCreatingEngagement, setIsCreatingEngagement] = useState(false);
  const [isActivatingEngagement, setIsActivatingEngagement] = useState(false);
  const [activateError, setActivateError] = useState<string | null>(null);

  const [createTargetOpen, setCreateTargetOpen] = useState(false);
  const [isCreatingTarget, setIsCreatingTarget] = useState(false);

  // Step 2: Authorizations, Scope Exclusions & Offline Policy Pre-check
  const [authState, setAuthState] = useState<{
    engagementId: string;
    items: AuthorizationDto[];
    error: string | null;
  }>({ engagementId: '', items: [], error: null });
  const [authReloadNonce, setAuthReloadNonce] = useState(0);
  const [createAuthOpen, setCreateAuthOpen] = useState(false);
  const [isCreatingAuth, setIsCreatingAuth] = useState(false);

  const [exclusionsState, setExclusionsState] = useState<{
    engagementId: string;
    items: ScopeExclusionDto[];
    total: number;
    error: string | null;
  }>({ engagementId: '', items: [], total: 0, error: null });
  const [exclusionsReloadNonce, setExclusionsReloadNonce] = useState(0);

  const [policyState, setPolicyState] = useState<{
    key: string;
    decision: PolicyDecisionDto | null;
    error: string | null;
  }>({ key: '', decision: null, error: null });
  const [policyReloadNonce, setPolicyReloadNonce] = useState(0);

  // Step 3: Execution Adapters & Tool Library
  const [adapterList, setAdapterList] = useState<ExecutionAdapterListResponse | null>(null);
  const [adaptersLoading, setAdaptersLoading] = useState(true);
  const [adaptersError, setAdaptersError] = useState<string | null>(null);
  const [toolsReloadNonce, setToolsReloadNonce] = useState(0);

  const [libraryTools, setLibraryTools] = useState<ToolProfileDto[]>([]);
  const [libraryLoading, setLibraryLoading] = useState(true);
  const [libraryError, setLibraryError] = useState<string | null>(null);

  const [selectedTools, setSelectedTools] = useState<SelectedToolSlot[]>([]);

  // Step 4: Details
  const [customAssessmentName, setCustomAssessmentName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [assessmentDescription, setAssessmentDescription] = useState('');

  // Step 5 & Outcome
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [createdAssessment, setCreatedAssessment] = useState<AssessmentDto | null>(null);

  const [isQueueingRun, setIsQueueingRun] = useState(false);
  const [queueError, setQueueError] = useState<string | null>(null);
  const [createdRun, setCreatedRun] = useState<AssessmentRunDetailDto | null>(null);

  const targetsSeqRef = useRef(0);
  const policySeqRef = useRef(0);

  const selectedEngagement = useMemo(
    () => engagements.find((e) => e.id === selectedEngagementId) ?? null,
    [engagements, selectedEngagementId],
  );
  const targetsMatchEngagement =
    Boolean(selectedEngagementId) && targetsState.engagementId === selectedEngagementId;
  const activeTargets = useMemo(
    () => (targetsMatchEngagement ? targetsState.items : []),
    [targetsMatchEngagement, targetsState.items],
  );
  const activeTargetsTotal = targetsMatchEngagement ? targetsState.total : 0;
  const activeTargetsTruncated = targetsMatchEngagement ? targetsState.truncated : false;
  const activeTargetsError = targetsMatchEngagement ? targetsState.error : null;
  const activeTargetsLoading = Boolean(selectedEngagementId) && !targetsMatchEngagement;
  const activeSelectedTargetId =
    selectedEngagementId && selectedTargetState.engagementId === selectedEngagementId
      ? selectedTargetState.targetId
      : '';
  const selectedTarget = useMemo(
    () => activeTargets.find((t) => t.id === activeSelectedTargetId) ?? null,
    [activeTargets, activeSelectedTargetId],
  );
  const assessmentName = nameTouched
    ? customAssessmentName
    : suggestAssessmentName(selectedEngagement, selectedTarget);

  const authMatchEngagement =
    Boolean(selectedEngagementId) && authState.engagementId === selectedEngagementId;
  const activeAuthorizations = useMemo(
    () => (authMatchEngagement ? authState.items : []),
    [authMatchEngagement, authState.items],
  );
  const activeAuthLoading = Boolean(selectedEngagementId) && !authMatchEngagement;
  const activeAuthError = authMatchEngagement ? authState.error : null;

  const exclusionsMatchEngagement =
    Boolean(selectedEngagementId) && exclusionsState.engagementId === selectedEngagementId;
  const activeExclusions = useMemo(
    () => (exclusionsMatchEngagement ? exclusionsState.items : []),
    [exclusionsMatchEngagement, exclusionsState.items],
  );
  const activeExclusionsTotal = exclusionsMatchEngagement ? exclusionsState.total : 0;
  const activeExclusionsLoading = Boolean(selectedEngagementId) && !exclusionsMatchEngagement;
  const activeExclusionsError = exclusionsMatchEngagement ? exclusionsState.error : null;

  const currentPolicyKey =
    selectedEngagementId && activeSelectedTargetId
      ? `${selectedEngagementId}:${activeSelectedTargetId}`
      : '';
  const policyMatchCurrent = Boolean(currentPolicyKey) && policyState.key === currentPolicyKey;
  const activePolicyDecision = policyMatchCurrent ? policyState.decision : null;
  const activePolicyLoading = Boolean(currentPolicyKey) && !policyMatchCurrent;
  const activePolicyError = policyMatchCurrent ? policyState.error : null;

  // Load all engagements
  useEffect(() => {
    let active = true;
    void loadAllEngagementsBounded(engagementsClient, () => !active).then((res) => {
      if (!active) return;
      if (res.ok) {
        setEngagements(res.items);
        setEngagementsTotal(res.total);
        setEngagementsTruncated(res.truncated);
        setEngagementsError(null);
        setSelectedEngagementId((prev) =>
          prev && res.items.some((e) => e.id === prev) ? prev : (res.items[0]?.id ?? ''),
        );
      } else {
        setEngagements([]);
        setEngagementsTotal(0);
        setEngagementsTruncated(false);
        setEngagementsError(res.error);
      }
      setEngagementsLoading(false);
    });
    return () => {
      active = false;
    };
  }, [engagementsClient, engagementsReloadNonce]);

  // Load targets for selected engagement (stale-guarded)
  useEffect(() => {
    if (!selectedEngagementId) {
      return;
    }
    const seq = ++targetsSeqRef.current;
    let active = true;
    void loadAllTargetsBounded(engagementsClient, selectedEngagementId, () => !active).then(
      (res) => {
        if (!active || seq !== targetsSeqRef.current) return;
        if (res.ok) {
          setTargetsState({
            engagementId: selectedEngagementId,
            items: res.items,
            total: res.total,
            truncated: res.truncated,
            error: null,
          });
          setSelectedTargetState((prev) => {
            const preserved =
              prev.engagementId === selectedEngagementId &&
              prev.targetId &&
              res.items.some((t) => t.id === prev.targetId)
                ? prev.targetId
                : (res.items[0]?.id ?? '');
            return { engagementId: selectedEngagementId, targetId: preserved };
          });
        } else {
          setTargetsState({
            engagementId: selectedEngagementId,
            items: [],
            total: 0,
            truncated: false,
            error: res.error,
          });
          setSelectedTargetState({ engagementId: selectedEngagementId, targetId: '' });
        }
      },
    );
    return () => {
      active = false;
    };
  }, [engagementsClient, selectedEngagementId, targetsReloadNonce]);

  // Load authorizations for selected engagement
  useEffect(() => {
    if (!selectedEngagementId) {
      return;
    }
    let active = true;
    void engagementsClient
      .listAuthorizations({ engagementId: selectedEngagementId, limit: 100, offset: 0 })
      .then((res) => {
        if (!active) return;
        if (res.ok) {
          setAuthState({
            engagementId: selectedEngagementId,
            items: res.data.items,
            error: null,
          });
        } else {
          setAuthState({
            engagementId: selectedEngagementId,
            items: [],
            error: res.error.message,
          });
        }
      });
    return () => {
      active = false;
    };
  }, [engagementsClient, selectedEngagementId, authReloadNonce]);

  // Load scope exclusions for selected engagement
  useEffect(() => {
    if (!selectedEngagementId) {
      return;
    }
    let active = true;
    void listScopeExclusions({ engagementId: selectedEngagementId, limit: 100, offset: 0 })
      .then((res) => {
        if (!active) return;
        setExclusionsState({
          engagementId: selectedEngagementId,
          items: res.items,
          total: res.total,
          error: null,
        });
      })
      .catch((err: unknown) => {
        if (!active) return;
        setExclusionsState({
          engagementId: selectedEngagementId,
          items: [],
          total: 0,
          error:
            err instanceof PolicySettingsIpcError
              ? err.message
              : 'Unable to load scope exclusions.',
        });
      });
    return () => {
      active = false;
    };
  }, [selectedEngagementId, exclusionsReloadNonce]);

  // Live deterministic offline policy pre-check
  useEffect(() => {
    if (!selectedEngagementId || !activeSelectedTargetId || !currentPolicyKey) {
      return;
    }
    const seq = ++policySeqRef.current;
    const requestKey = currentPolicyKey;
    let active = true;
    void evaluateEngagementPolicy({
      engagementId: selectedEngagementId,
      targetId: activeSelectedTargetId,
      checkpoint: 'assessment_create',
      requireTarget: true,
    })
      .then((decision) => {
        if (!active || seq !== policySeqRef.current) return;
        setPolicyState({ key: requestKey, decision, error: null });
      })
      .catch((err: unknown) => {
        if (!active || seq !== policySeqRef.current) return;
        setPolicyState({
          key: requestKey,
          decision: null,
          error:
            err instanceof PolicySettingsIpcError
              ? err.message
              : 'Unable to evaluate offline policy pre-check.',
        });
      });
    return () => {
      active = false;
    };
  }, [selectedEngagementId, activeSelectedTargetId, currentPolicyKey, authReloadNonce, policyReloadNonce]);

  // Load execution adapters and Tool Library profiles
  useEffect(() => {
    let active = true;
    void listExecutionAdapters()
      .then((res) => {
        if (!active) return;
        setAdapterList(res);
        setAdaptersError(null);
        setAdaptersLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setAdapterList(null);
        setAdaptersError(
          err instanceof ExecutionIpcError
            ? err.message
            : 'Unable to inspect execution adapter readiness.',
        );
        setAdaptersLoading(false);
      });

    void listTools({ limit: 100, offset: 0 })
      .then((res) => {
        if (!active) return;
        setLibraryTools(res.items.filter((t) => t.status !== 'removed'));
        setLibraryError(null);
        setLibraryLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setLibraryTools([]);
        setLibraryError(
          err instanceof ToolsIpcError ? err.message : 'Unable to load Tool Library profiles.',
        );
        setLibraryLoading(false);
      });

    return () => {
      active = false;
    };
  }, [toolsReloadNonce]);

  const readiness = useMemo(
    () =>
      computeWorkflowReadiness({
        engagement: selectedEngagement,
        target: selectedTarget,
        authorizations: activeAuthorizations,
        policyDecision: activePolicyDecision,
        selectedTools,
        assessmentName,
      }),
    [
      selectedEngagement,
      selectedTarget,
      activeAuthorizations,
      activePolicyDecision,
      selectedTools,
      assessmentName,
    ],
  );

  const readySelectedTools = useMemo(
    () => selectedTools.filter((t) => t.ready),
    [selectedTools],
  );
  const blockedSelectedTools = useMemo(
    () => selectedTools.filter((t) => !t.ready),
    [selectedTools],
  );

  const handleCreateEngagement = useCallback(
    async (request: CreateEngagementRequest) => {
      setIsCreatingEngagement(true);
      try {
        const res = await engagementsClient.createEngagement(request);
        if (res.ok) {
          setEngagements((prev) => [res.data, ...prev]);
          setEngagementsTotal((t) => t + 1);
          setSelectedEngagementId(res.data.id);
          setSelectedTargetState({ engagementId: res.data.id, targetId: '' });
          setPolicyState({ key: '', decision: null, error: null });
          setActivateError(null);
          setPolicyReloadNonce((n) => n + 1);
        }
        return res;
      } finally {
        setIsCreatingEngagement(false);
      }
    },
    [engagementsClient],
  );

  const handleActivateEngagement = useCallback(async () => {
    if (!selectedEngagement || isActivatingEngagement) return;
    setIsActivatingEngagement(true);
    setActivateError(null);
    const res = await engagementsClient.updateEngagement({
      engagementId: selectedEngagement.id,
      status: 'active',
    });
    if (res.ok) {
      setEngagements((prev) => prev.map((e) => (e.id === res.data.id ? res.data : e)));
      setPolicyState({ key: '', decision: null, error: null });
      setPolicyReloadNonce((n) => n + 1);
    } else {
      setActivateError(res.error.message);
    }
    setIsActivatingEngagement(false);
  }, [engagementsClient, isActivatingEngagement, selectedEngagement]);

  const handleCreateTarget = useCallback(
    async (request: Omit<CreateTargetRequest, 'engagementId'>) => {
      setIsCreatingTarget(true);
      try {
        const res = await engagementsClient.createTarget({
          engagementId: selectedEngagementId,
          ...request,
        });
        if (res.ok) {
          setTargetsState((prev) => {
            const base =
              prev.engagementId === selectedEngagementId
                ? prev
                : { engagementId: selectedEngagementId, items: [], total: 0, truncated: false, error: null };
            return {
              ...base,
              items: [...base.items, res.data],
              total: base.total + 1,
              error: null,
            };
          });
          setSelectedTargetState({ engagementId: selectedEngagementId, targetId: res.data.id });
          setPolicyState({ key: '', decision: null, error: null });
          setPolicyReloadNonce((n) => n + 1);
        }
        return res;
      } finally {
        setIsCreatingTarget(false);
      }
    },
    [engagementsClient, selectedEngagementId],
  );

  const handleCreateAuthorization = useCallback(
    async (request: Omit<CreateAuthorizationRequest, 'engagementId'>) => {
      setIsCreatingAuth(true);
      try {
        const res = await engagementsClient.createAuthorization({
          engagementId: selectedEngagementId,
          ...request,
        });
        if (res.ok) {
          setAuthState((prev) => {
            const items = prev.engagementId === selectedEngagementId ? prev.items : [];
            return {
              engagementId: selectedEngagementId,
              items: [res.data, ...items],
              error: null,
            };
          });
          setPolicyState({ key: '', decision: null, error: null });
          setAuthReloadNonce((n) => n + 1);
        }
        return res;
      } finally {
        setIsCreatingAuth(false);
      }
    },
    [engagementsClient, selectedEngagementId],
  );

  const addAdapterSlot = (adapter: ExecutionAdapterListResponse['items'][number]) => {
    setSelectedTools((prev) => {
      if (prev.length >= MAX_WIZARD_TOOL_SLOTS) return prev;
      return [...prev, adapterToSlot(adapter)];
    });
  };

  const addLibraryToolSlot = (tool: ToolProfileDto) => {
    setSelectedTools((prev) => {
      if (prev.length >= MAX_WIZARD_TOOL_SLOTS) return prev;
      if (prev.some((s) => s.key === `library:${tool.id}`)) return prev;
      return [...prev, libraryToolToSlot(tool)];
    });
  };

  const removeSlot = (key: string) => {
    setSelectedTools((prev) => prev.filter((s) => s.key !== key));
  };

  const moveSlot = (index: number, delta: -1 | 1) => {
    setSelectedTools((prev) => {
      const targetIndex = index + delta;
      if (targetIndex < 0 || targetIndex >= prev.length) return prev;
      const next = [...prev];
      const [moved] = next.splice(index, 1);
      if (moved) {
        next.splice(targetIndex, 0, moved);
      }
      return next;
    });
  };

  const updateSlot = (key: string, patch: Partial<SelectedToolSlot>) => {
    setSelectedTools((prev) => prev.map((s) => (s.key === key ? { ...s, ...patch } : s)));
  };

  const handleCreateAssessment = async () => {
    if (!selectedEngagementId || !activeSelectedTargetId) {
      setSubmitError('Select an engagement and target before submitting.');
      return;
    }
    const trimmedName = assessmentName.trim();
    if (!trimmedName) {
      setSubmitError('Assessment name is required.');
      return;
    }
    if (trimmedName.length > MAX_ASSESSMENT_NAME_LEN) {
      setSubmitError(`Assessment name must be at most ${MAX_ASSESSMENT_NAME_LEN} characters.`);
      return;
    }
    const trimmedDesc = assessmentDescription.trim();
    if (trimmedDesc.length > MAX_ASSESSMENT_DESCRIPTION_LEN) {
      setSubmitError(`Description must be at most ${MAX_ASSESSMENT_DESCRIPTION_LEN} characters.`);
      return;
    }

    setIsSubmitting(true);
    setSubmitError(null);
    setQueueError(null);
    setCreatedRun(null);
    try {
      const created = await createAssessment({
        engagementId: selectedEngagementId,
        targetId: activeSelectedTargetId,
        name: trimmedName,
        description: trimmedDesc || null,
      });
      setCreatedAssessment(created);
    } catch (err) {
      setSubmitError(
        err instanceof AssessmentIpcError
          ? err.message
          : 'Failed to create assessment via Checkpoint A.',
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleQueueRun = async (slotsToRun: readonly SelectedToolSlot[]) => {
    if (!createdAssessment || slotsToRun.length === 0 || isQueueingRun) return;
    setIsQueueingRun(true);
    setQueueError(null);
    try {
      const detail = await createAssessmentRun({
        assessmentId: createdAssessment.id,
        executionMode: 'sequential',
        maxConcurrency: 1,
        toolSlots: slotsToRun.map((slot) => ({
          toolId: slot.toolId,
          toolVersion: slot.toolVersion,
          toolConfig: buildSlotToolConfig(slot),
          timeoutSeconds: slot.timeoutSeconds,
          ...(slot.pinnedCommitSha ? { toolCommitSha: slot.pinnedCommitSha } : {}),
        })),
      });
      setCreatedRun(detail);
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : typeof err === 'object' &&
              err !== null &&
              'message' in err &&
              typeof (err as { message: unknown }).message === 'string'
            ? (err as { message: string }).message
            : 'Unable to queue multi-tool run (Checkpoint B).';
      setQueueError(message);
    } finally {
      setIsQueueingRun(false);
    }
  };

  const handleResetWizard = () => {
    setCreatedAssessment(null);
    setCreatedRun(null);
    setSubmitError(null);
    setQueueError(null);
    setSelectedTools([]);
    setAssessmentDescription('');
    setNameTouched(false);
    setActiveStep(0);
    setPolicyReloadNonce((n) => n + 1);
  };

  const stepStatus = (index: number): { label: string; tint: CrystallineTint } => {
    if (index === 0) {
      if (selectedEngagement && selectedTarget) {
        return selectedEngagement.status === 'active'
          ? { label: 'Set', tint: 'mint' }
          : { label: 'Draft', tint: 'amber' };
      }
      return { label: 'Pending', tint: 'slate' };
    }
    if (index === 1) {
      if (activePolicyDecision?.outcome === 'allow') return { label: 'Allow', tint: 'mint' };
      if (activePolicyDecision?.outcome === 'deny') return { label: 'Deny', tint: 'red' };
      if (activePolicyDecision?.outcome === 'indeterminate') return { label: 'Check', tint: 'amber' };
      return { label: 'Pending', tint: 'slate' };
    }
    if (index === 2) {
      if (selectedTools.length === 0) return { label: 'Optional', tint: 'slate' };
      return blockedSelectedTools.length > 0
        ? { label: `${readySelectedTools.length}/${selectedTools.length} Ready`, tint: 'amber' }
        : { label: `${selectedTools.length} Ready`, tint: 'mint' };
    }
    if (index === 3) {
      return assessmentName.trim()
        ? { label: 'Set', tint: 'mint' }
        : { label: 'Required', tint: 'slate' };
    }
    return { label: 'Checkpoint A', tint: 'indigo' };
  };

  return (
    <Box data-testid="new-assessment-page">
      <PageHeader
        eyebrow="Guided Assessment Workflow"
        title="New Assessment"
        description="Configure an authorized engagement, target, policy settings, and security tools in one continuous workflow. Assessment creation runs Checkpoint A only and never auto-executes tools."
        action={
          <Button
            component={RouterLink}
            to="/assessments"
            variant="outlined"
            color="inherit"
          >
            View Assessments
          </Button>
        }
      />

      {/* Stepper Bar */}
      {!createdAssessment ? (
        <Box
          component="nav"
          aria-label="New assessment steps"
          sx={{
            display: 'grid',
            gridTemplateColumns: {
              xs: '1fr',
              sm: 'repeat(2, 1fr)',
              lg: 'repeat(5, 1fr)',
            },
            gap: '10px',
            mb: '24px',
          }}
        >
          {WIZARD_STEPS.map((step) => {
            const badge = stepStatus(step.index);
            const isCurrent = activeStep === step.index;
            return (
              <Box
                key={step.index}
                component="button"
                type="button"
                onClick={() => setActiveStep(step.index)}
                aria-current={isCurrent ? 'step' : undefined}
                data-testid={`wizard-step-${step.index}`}
                sx={(theme) => ({
                  textAlign: 'left',
                  p: '12px 14px',
                  borderRadius: '10px',
                  border: `1px solid ${isCurrent ? theme.palette.primary.main : theme.palette.divider}`,
                  bgcolor: isCurrent ? theme.palette.action.selected : theme.palette.background.paper,
                  color: 'inherit',
                  cursor: 'pointer',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '6px',
                  transition: 'border-color 140ms ease, background-color 140ms ease',
                  '&:hover': {
                    borderColor: theme.palette.primary.main,
                  },
                })}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                  <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 700 }}>
                    Step {step.index + 1}
                  </Typography>
                  <StatusBadge label={badge.label} tint={badge.tint} size="small" />
                </Box>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  {step.title}
                </Typography>
                <Typography variant="caption" color="text.secondary">
                  {step.subtitle}
                </Typography>
              </Box>
            );
          })}
        </Box>
      ) : null}

      {/* Main Layout */}
      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', lg: 'minmax(0, 1fr) 340px' },
          gap: '24px',
          alignItems: 'start',
        }}
      >
        {/* Left: Active Step or Outcome */}
        <Box sx={{ minWidth: 0, display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {createdAssessment ? (
            <Card data-testid="new-assessment-outcome">
              <CardHeader
                title="Checkpoint A Result"
                subheader={`Assessment ID: ${createdAssessment.id}`}
                action={
                  <StatusBadge
                    label={getAssessmentStatusPresentation(createdAssessment.status).label}
                    tint={getAssessmentStatusPresentation(createdAssessment.status).tint}
                  />
                }
              />
              <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <Alert
                  severity={
                    createdAssessment.status === 'policy_verified'
                      ? blockedSelectedTools.length > 0
                        ? 'warning'
                        : 'success'
                      : createdAssessment.status === 'policy_indeterminate'
                        ? 'warning'
                        : 'error'
                  }
                  icon={
                    createdAssessment.status === 'policy_verified' &&
                    blockedSelectedTools.length === 0 ? (
                      <IconCheck />
                    ) : (
                      <IconAlertTriangle />
                    )
                  }
                >
                  {createdAssessment.status === 'policy_verified'
                    ? blockedSelectedTools.length > 0
                      ? 'Policy Verified — Awaiting Tool Preparation. Assessment was recorded by Checkpoint A without launching any tool.'
                      : 'Policy Verified by Checkpoint A. No scan has started automatically (allowsExecution remains false).'
                    : createdAssessment.status === 'policy_denied'
                      ? 'Checkpoint A denied this assessment. Review the reason codes below before adjusting scope or authorization.'
                      : 'Checkpoint A could not conclusively verify policy or DNS. Review the reason codes below and retry when resolved.'}
                </Alert>

                <Box
                  sx={{
                    display: 'grid',
                    gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                    gap: '12px',
                  }}
                >
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Checkpoint A Outcome
                    </Typography>
                    <Box sx={{ mt: '4px' }}>
                      <StatusBadge
                        label={
                          getPolicyOutcomePresentation(createdAssessment.checkpointAOutcome).label
                        }
                        tint={
                          getPolicyOutcomePresentation(createdAssessment.checkpointAOutcome).tint
                        }
                        size="small"
                      />
                    </Box>
                  </Box>
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Snapshot ID
                    </Typography>
                    <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', mt: '4px' }}>
                      {createdAssessment.checkpointASnapshotId ?? '—'}
                    </Typography>
                  </Box>
                </Box>

                <Box>
                  <Typography variant="caption" color="text.secondary">
                    Reason Codes
                  </Typography>
                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: '6px', mt: '6px' }}>
                    {createdAssessment.checkpointAReasonCodes.map((code) => (
                      <Box
                        key={code}
                        sx={{ display: 'flex', alignItems: 'baseline', gap: '8px', flexWrap: 'wrap' }}
                      >
                        <Chip
                          label={code}
                          size="small"
                          sx={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}
                        />
                        <Typography variant="caption" color="text.secondary">
                          {explainPolicyReasonCode(code)}
                        </Typography>
                      </Box>
                    ))}
                  </Box>
                </Box>

                <Alert severity="info" icon={<IconLock />}>
                  Execution invariant enforced: <code>allowsExecution = false</code> on the
                  assessment record. Queuing a run requires an explicit separate operator action
                  through Checkpoint B.
                </Alert>

                {queueError ? (
                  <Alert severity="error" icon={<IconAlertTriangle />} data-testid="queue-run-error">
                    {queueError}
                  </Alert>
                ) : null}

                {createdRun ? (
                  <Alert severity="success" icon={<IconCheck />} data-testid="created-run-banner">
                    Multi-tool run <code>{createdRun.run.id}</code> queued with status{' '}
                    <strong>{createdRun.run.status}</strong> ({createdRun.children.length} tool
                    execution{createdRun.children.length === 1 ? '' : 's'}). Checkpoint B completed.
                  </Alert>
                ) : null}

                {/* Explicit Checkpoint B action (never automatic) */}
                {createdAssessment.status === 'policy_verified' && !createdRun ? (
                  <Box
                    sx={(theme) => ({
                      p: '16px',
                      borderRadius: '10px',
                      border: `1px solid ${theme.palette.divider}`,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '12px',
                    })}
                  >
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      Next Step: Explicit Multi-Tool Run Preparation (Checkpoint B)
                    </Typography>
                    {selectedTools.length === 0 ? (
                      <Typography variant="caption" color="text.secondary">
                        No tools were selected in this wizard. You can prepare a run later from the
                        Assessments detail view or inspect tools in the Tool Library.
                      </Typography>
                    ) : blockedSelectedTools.length > 0 ? (
                      <>
                        <Typography variant="caption" color="text.secondary">
                          {blockedSelectedTools.length} selected tool(s) are not ready:{' '}
                          {blockedSelectedTools
                            .map((t) => `${t.displayName} (${t.readinessReasonCode})`)
                            .join(', ')}
                          . Complete preparation in Tool Library or queue only the ready tool(s).
                        </Typography>
                        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
                          {readySelectedTools.length > 0 ? (
                            <Button
                              variant="contained"
                              color="primary"
                              disabled={isQueueingRun}
                              onClick={() => void handleQueueRun(readySelectedTools)}
                              data-testid="queue-ready-tools-button"
                            >
                              {isQueueingRun
                                ? 'Queueing...'
                                : `Queue Ready Tools Only (${readySelectedTools.length})`}
                            </Button>
                          ) : null}
                          <Button component={RouterLink} to="/tools" variant="outlined">
                            Open Tool Library
                          </Button>
                        </Box>
                      </>
                    ) : (
                      <>
                        <Typography variant="caption" color="text.secondary">
                          All {selectedTools.length} selected tool(s) are ready. Click below to run
                          Checkpoint B and queue sequential execution.
                        </Typography>
                        <Box>
                          <Button
                            variant="contained"
                            color="primary"
                            disabled={isQueueingRun}
                            onClick={() => void handleQueueRun(selectedTools)}
                            data-testid="queue-run-button"
                          >
                            {isQueueingRun
                              ? 'Queueing...'
                              : 'Prepare & Queue Multi-Tool Run (Checkpoint B)'}
                          </Button>
                        </Box>
                      </>
                    )}
                  </Box>
                ) : null}

                <Divider />
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
                  <Button
                    component={RouterLink}
                    to={`/assessments?engagementId=${encodeURIComponent(createdAssessment.engagementId)}&assessmentId=${encodeURIComponent(createdAssessment.id)}`}
                    variant="contained"
                    color="primary"
                    data-testid="view-created-assessment-link"
                  >
                    Open in Assessments
                  </Button>
                  {createdAssessment.status !== 'policy_verified' ? (
                    <Button
                      variant="outlined"
                      onClick={() => {
                        setCreatedAssessment(null);
                        setActiveStep(1);
                      }}
                    >
                      Adjust Authorization / Scope
                    </Button>
                  ) : null}
                  <Button variant="outlined" color="inherit" onClick={handleResetWizard}>
                    Start Another Assessment
                  </Button>
                </Box>
              </CardContent>
            </Card>
          ) : null}

          {/* STEP 1: ENGAGEMENT & TARGET */}
          {!createdAssessment && activeStep === 0 ? (
            <Card data-testid="wizard-panel-0">
              <CardHeader
                title="Step 1 — Engagement & Target"
                subheader="Select an existing engagement and registered target, or create them inline."
                action={
                  <Button
                    variant="outlined"
                    size="small"
                    startIcon={<IconPlus />}
                    onClick={() => setCreateEngagementOpen(true)}
                    data-testid="inline-new-engagement-button"
                  >
                    New Engagement
                  </Button>
                }
              />
              <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
                {engagementsError ? (
                  <Alert
                    severity="error"
                    icon={<IconAlertTriangle />}
                    data-testid="engagements-load-error"
                    action={
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<IconRefresh />}
                        onClick={() => {
                          setEngagementsLoading(true);
                          setEngagementsReloadNonce((n) => n + 1);
                        }}
                      >
                        Retry
                      </Button>
                    }
                  >
                    {engagementsError.message}
                  </Alert>
                ) : null}

                {engagementsTruncated ? (
                  <Alert severity="warning" icon={<IconInfoCircle />}>
                    Showing first {engagements.length} of {engagementsTotal} engagements.
                  </Alert>
                ) : null}

                {engagementsLoading ? (
                  <Typography variant="body2" color="text.secondary">
                    Loading engagements...
                  </Typography>
                ) : engagements.length === 0 && !engagementsError ? (
                  <Alert
                    severity="info"
                    icon={<IconInfoCircle />}
                    data-testid="no-engagements-alert"
                    action={
                      <Button
                        size="small"
                        variant="contained"
                        onClick={() => setCreateEngagementOpen(true)}
                      >
                        Create First Engagement
                      </Button>
                    }
                  >
                    No engagements exist yet. Create an engagement inline to define your authorized
                    target scope.
                  </Alert>
                ) : (
                  <FormControl fullWidth>
                    <InputLabel id="wizard-engagement-label">Engagement</InputLabel>
                    <Select
                      labelId="wizard-engagement-label"
                      label="Engagement"
                      value={selectedEngagementId}
                      onChange={(e) => {
                        const nextId = e.target.value;
                        setSelectedEngagementId(nextId);
                        setSelectedTargetState({ engagementId: nextId, targetId: '' });
                        setPolicyState({ key: '', decision: null, error: null });
                        setActivateError(null);
                      }}
                      data-testid="wizard-engagement-select"
                    >
                      {engagements.map((eng) => (
                        <MenuItem key={eng.id} value={eng.id}>
                          {eng.name} ({getEngagementStatusPresentation(eng.status).label})
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                )}

                {selectedEngagement && selectedEngagement.status === 'draft' ? (
                  <Alert
                    severity="warning"
                    icon={<IconAlertTriangle />}
                    data-testid="draft-engagement-alert"
                    action={
                      <Button
                        size="small"
                        variant="contained"
                        color="warning"
                        disabled={isActivatingEngagement}
                        onClick={() => void handleActivateEngagement()}
                        data-testid="activate-engagement-button"
                      >
                        {isActivatingEngagement ? 'Activating...' : 'Activate Engagement'}
                      </Button>
                    }
                  >
                    This engagement is in <strong>Draft</strong> status. Policy Checkpoint A
                    requires an <strong>Active</strong> engagement to return ALLOW.
                  </Alert>
                ) : null}

                {selectedEngagement &&
                selectedEngagement.status !== 'draft' &&
                selectedEngagement.status !== 'active' ? (
                  <Alert severity="warning" icon={<IconAlertTriangle />}>
                    This engagement is{' '}
                    <strong>{getEngagementStatusPresentation(selectedEngagement.status).label}</strong>
                    . Checkpoint A denies assessments on non-active engagements.
                  </Alert>
                ) : null}

                {activateError ? (
                  <Alert severity="error" icon={<IconAlertTriangle />}>
                    {activateError}
                  </Alert>
                ) : null}

                <Divider />

                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '12px',
                    flexWrap: 'wrap',
                  }}
                >
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Authorized Target
                  </Typography>
                  <Button
                    variant="outlined"
                    size="small"
                    startIcon={<IconPlus />}
                    disabled={!selectedEngagementId}
                    onClick={() => setCreateTargetOpen(true)}
                    data-testid="inline-add-target-button"
                  >
                    Add Target
                  </Button>
                </Box>

                {activeTargetsError ? (
                  <Alert
                    severity="error"
                    icon={<IconAlertTriangle />}
                    action={
                      <Button
                        size="small"
                        variant="outlined"
                        onClick={() => {
                          setTargetsState({
                            engagementId: '',
                            items: [],
                            total: 0,
                            truncated: false,
                            error: null,
                          });
                          setTargetsReloadNonce((n) => n + 1);
                        }}
                      >
                        Retry
                      </Button>
                    }
                  >
                    {activeTargetsError.message}
                  </Alert>
                ) : null}

                {activeTargetsTruncated ? (
                  <Alert severity="warning" icon={<IconInfoCircle />}>
                    Showing first {activeTargets.length} of {activeTargetsTotal} targets.
                  </Alert>
                ) : null}

                {activeTargetsLoading ? (
                  <Typography variant="body2" color="text.secondary">
                    Loading targets...
                  </Typography>
                ) : !selectedEngagementId ? (
                  <Typography variant="body2" color="text.secondary">
                    Select or create an engagement first.
                  </Typography>
                ) : activeTargets.length === 0 && !activeTargetsError ? (
                  <Alert severity="info" icon={<IconTargetScope />}>
                    No targets registered in this engagement yet. Click <strong>Add Target</strong>{' '}
                    to register a URL, hostname, IP, or CIDR range.
                  </Alert>
                ) : (
                  <FormControl fullWidth>
                    <InputLabel id="wizard-target-label">Target</InputLabel>
                    <Select
                      labelId="wizard-target-label"
                      label="Target"
                      value={activeSelectedTargetId}
                      onChange={(e) => {
                        setSelectedTargetState({
                          engagementId: selectedEngagementId,
                          targetId: e.target.value,
                        });
                        setPolicyState({ key: '', decision: null, error: null });
                      }}
                      data-testid="wizard-target-select"
                    >
                      {activeTargets.map((tgt) => (
                        <MenuItem key={tgt.id} value={tgt.id}>
                          {tgt.name} — {tgt.value} ({getTargetTypePresentation(tgt.targetType).label})
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                )}

                <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', pt: '4px' }}>
                  <Button
                    variant="contained"
                    color="primary"
                    disabled={!selectedEngagementId || !activeSelectedTargetId}
                    onClick={() => setActiveStep(1)}
                  >
                    Continue to Authorization & Scope
                  </Button>
                </Box>
              </CardContent>
            </Card>
          ) : null}

          {/* STEP 2: AUTHORIZATION & SCOPE REVIEW */}
          {!createdAssessment && activeStep === 1 ? (
            <>
              <Card data-testid="wizard-panel-1">
                <CardHeader
                  title="Step 2 — Authorization Records"
                  subheader="Written authorization covering the current UTC time is required for Checkpoint A."
                  action={
                    <Button
                      variant="outlined"
                      size="small"
                      startIcon={<IconPlus />}
                      disabled={!selectedEngagementId}
                      onClick={() => setCreateAuthOpen(true)}
                      data-testid="inline-add-auth-button"
                    >
                      Record Authorization
                    </Button>
                  }
                />
                <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {!selectedEngagementId ? (
                    <Alert severity="info">Select an engagement in Step 1 first.</Alert>
                  ) : activeAuthLoading ? (
                    <Typography variant="body2" color="text.secondary">
                      Loading authorization records...
                    </Typography>
                  ) : activeAuthError ? (
                    <Alert severity="error" icon={<IconAlertTriangle />}>
                      {activeAuthError}
                    </Alert>
                  ) : activeAuthorizations.length === 0 ? (
                    <Alert severity="warning" icon={<IconAlertTriangle />}>
                      No authorization records exist for this engagement. Record written
                      authorization before submitting Checkpoint A.
                    </Alert>
                  ) : (
                    <>
                      {readiness.authorizationRevoked ? (
                        <Alert severity="error" icon={<IconAlertTriangle />}>
                          The backend policy engine reported a revoked authorization record. Record
                          a new active authorization before submitting Checkpoint A.
                        </Alert>
                      ) : null}
                      {activeAuthorizations.map((auth) => {
                        const validity = classifyAuthorizationValidity(
                          auth.validFrom,
                          auth.validUntil,
                        );
                        const notMatchedByPolicy =
                          activePolicyDecision !== null &&
                          validity.kind === 'within_window' &&
                          !activePolicyDecision.matchedAuthorizationIds.includes(auth.id);
                        return (
                          <Box
                            key={auth.id}
                            sx={(theme) => ({
                              p: '12px 14px',
                              borderRadius: '8px',
                              border: `1px solid ${theme.palette.divider}`,
                              display: 'flex',
                              alignItems: 'flex-start',
                              justifyContent: 'space-between',
                              gap: '12px',
                              flexWrap: 'wrap',
                            })}
                          >
                            <Box>
                              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                {auth.authorizationReference}
                              </Typography>
                              <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                                Authorized by: {auth.authorizedBy}
                              </Typography>
                              <Typography
                                variant="caption"
                                color="text.disabled"
                                sx={{ fontFamily: 'var(--font-mono)', display: 'block' }}
                              >
                                {formatUtcTimestamp(auth.validFrom)} → {formatUtcTimestamp(auth.validUntil)}
                              </Typography>
                            </Box>
                            <Box sx={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                              <StatusBadge label={validity.label} tint={validity.tint} size="small" />
                              {notMatchedByPolicy ? (
                                <StatusBadge
                                  label={
                                    readiness.authorizationRevoked
                                      ? 'Revoked / Not Matched'
                                      : 'Not Matched by Policy'
                                  }
                                  tint="red"
                                  size="small"
                                />
                              ) : null}
                            </Box>
                          </Box>
                        );
                      })}
                    </>
                  )}
                </CardContent>
              </Card>

              {selectedEngagementId ? (
                <PolicySettingsSection
                  engagementId={selectedEngagementId}
                  onSettingsChanged={() => {
                    setPolicyState({ key: '', decision: null, error: null });
                    setPolicyReloadNonce((n) => n + 1);
                  }}
                />
              ) : null}

              <Card>
                <CardHeader
                  title="Scope Exclusions"
                  subheader={`Explicitly excluded hosts, IPs, CIDRs, or URLs (${activeExclusionsTotal})`}
                  action={
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={<IconRefresh />}
                      disabled={!selectedEngagementId}
                      onClick={() => {
                        setExclusionsState({
                          engagementId: '',
                          items: [],
                          total: 0,
                          error: null,
                        });
                        setExclusionsReloadNonce((n) => n + 1);
                      }}
                    >
                      Refresh
                    </Button>
                  }
                />
                <CardContent>
                  {activeExclusionsLoading ? (
                    <Typography variant="body2" color="text.secondary">
                      Loading scope exclusions...
                    </Typography>
                  ) : activeExclusionsError ? (
                    <Alert severity="error" icon={<IconAlertTriangle />}>
                      {activeExclusionsError}
                    </Alert>
                  ) : activeExclusions.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                      No explicit scope exclusions configured for this engagement. Default-deny
                      scope rules still apply.
                    </Typography>
                  ) : (
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                      {activeExclusions.map((excl) => (
                        <Box
                          key={excl.id}
                          sx={(theme) => ({
                            p: '10px 12px',
                            borderRadius: '8px',
                            border: `1px solid ${theme.palette.divider}`,
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '12px',
                            flexWrap: 'wrap',
                          })}
                        >
                          <Box>
                            <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)' }}>
                              {excl.canonicalValue}
                            </Typography>
                            {excl.description ? (
                              <Typography variant="caption" color="text.secondary">
                                {excl.description}
                              </Typography>
                            ) : null}
                          </Box>
                          <StatusBadge
                            label={getTargetTypePresentation(excl.exclusionType).label}
                            tint="red"
                            size="small"
                          />
                        </Box>
                      ))}
                    </Box>
                  )}
                </CardContent>
              </Card>

              <Card data-testid="policy-precheck-card">
                <CardHeader
                  title="Offline Policy Pre-Check"
                  subheader="Deterministic evaluation without DNS lookups or target traffic"
                  action={
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      {activePolicyDecision ? (
                        <StatusBadge
                          label={getPolicyOutcomePresentation(activePolicyDecision.outcome).label}
                          tint={getPolicyOutcomePresentation(activePolicyDecision.outcome).tint}
                          size="small"
                        />
                      ) : null}
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<IconRefresh />}
                        disabled={!selectedEngagementId || !activeSelectedTargetId || activePolicyLoading}
                        onClick={() => {
                          setPolicyState({ key: '', decision: null, error: null });
                          setPolicyReloadNonce((n) => n + 1);
                        }}
                        data-testid="rerun-policy-precheck-button"
                      >
                        Re-run Pre-Check
                      </Button>
                    </Box>
                  }
                />
                <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {!activeSelectedTargetId ? (
                    <Alert severity="info">Select a target in Step 1 to run pre-check.</Alert>
                  ) : activePolicyLoading ? (
                    <Typography variant="body2" color="text.secondary">
                      Evaluating deterministic policy...
                    </Typography>
                  ) : activePolicyError ? (
                    <Alert severity="error" icon={<IconAlertTriangle />}>
                      {activePolicyError}
                    </Alert>
                  ) : activePolicyDecision ? (
                    <>
                      <Alert
                        severity={
                          activePolicyDecision.outcome === 'allow'
                            ? 'success'
                            : activePolicyDecision.outcome === 'indeterminate'
                              ? 'warning'
                              : 'error'
                        }
                        icon={
                          activePolicyDecision.outcome === 'allow' ? (
                            <IconCheck />
                          ) : (
                            <IconAlertTriangle />
                          )
                        }
                      >
                        {activePolicyDecision.explanation}
                      </Alert>
                      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                        {activePolicyDecision.addressTier ? (
                          <Chip
                            size="small"
                            label={`Tier: ${activePolicyDecision.addressTier}`}
                            variant="outlined"
                          />
                        ) : null}
                        {activePolicyDecision.scopeStatus ? (
                          <Chip
                            size="small"
                            label={`Scope: ${activePolicyDecision.scopeStatus}`}
                            variant="outlined"
                          />
                        ) : null}
                        <Chip
                          size="small"
                          label={`DNS verified: ${activePolicyDecision.dnsVerified ? 'Yes' : 'At submit'}`}
                          variant="outlined"
                        />
                        {activePolicyDecision.policyVersion ? (
                          <Chip
                            size="small"
                            label={`Policy v${activePolicyDecision.policyVersion}`}
                            variant="outlined"
                          />
                        ) : null}
                      </Box>
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        {activePolicyDecision.reasonCodes.map((code) => (
                          <Typography key={code} variant="caption" color="text.secondary">
                            <code style={{ fontFamily: 'var(--font-mono)' }}>{code}</code> —{' '}
                            {explainPolicyReasonCode(code)}
                          </Typography>
                        ))}
                      </Box>
                    </>
                  ) : null}
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', pt: '6px' }}>
                    <Button variant="outlined" onClick={() => setActiveStep(0)}>
                      Back
                    </Button>
                    <Button variant="contained" onClick={() => setActiveStep(2)}>
                      Continue to Security Tools
                    </Button>
                  </Box>
                </CardContent>
              </Card>
            </>
          ) : null}

          {/* STEP 3: SECURITY TOOLS & READINESS */}
          {!createdAssessment && activeStep === 2 ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: '20px' }} data-testid="wizard-panel-2">
              <Card>
                <CardHeader
                  title="Step 3 — Built-in & Dedicated Execution Adapters"
                  subheader={
                    adapterList
                      ? `Host builder isolation: ${adapterList.builderIsolationMode} — ${adapterList.builderIsolationNote}`
                      : 'Honest runtime readiness reported by the backend'
                  }
                  action={
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={<IconRefresh />}
                      onClick={() => {
                        setAdaptersLoading(true);
                        setAdaptersError(null);
                        setLibraryLoading(true);
                        setLibraryError(null);
                        setToolsReloadNonce((n) => n + 1);
                      }}
                    >
                      Refresh
                    </Button>
                  }
                />
                <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {adaptersLoading ? (
                    <Typography variant="body2" color="text.secondary">
                      Checking execution adapter readiness...
                    </Typography>
                  ) : adaptersError ? (
                    <Alert severity="error" icon={<IconAlertTriangle />}>
                      {adaptersError}
                    </Alert>
                  ) : !adapterList || adapterList.items.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                      No execution adapters reported.
                    </Typography>
                  ) : (
                    adapterList.items.map((adapter) => (
                      <Box
                        key={`${adapter.toolId}@${adapter.toolVersion}`}
                        data-testid={`adapter-card-${adapter.toolId}`}
                        sx={(theme) => ({
                          p: '14px',
                          borderRadius: '10px',
                          border: `1px solid ${theme.palette.divider}`,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '8px',
                        })}
                      >
                        <Box
                          sx={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '12px',
                            flexWrap: 'wrap',
                          }}
                        >
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                            <Typography variant="body2" sx={{ fontWeight: 600 }}>
                              {adapter.displayName}
                            </Typography>
                            <Chip
                              label={`v${adapter.toolVersion}`}
                              size="small"
                              variant="outlined"
                            />
                            {adapter.isSimulated ? (
                              <StatusBadge label="Simulated" tint="slate" size="small" />
                            ) : null}
                            <StatusBadge
                              label={adapter.ready ? 'Ready' : `Blocked (${adapter.readinessReasonCode})`}
                              tint={adapter.ready ? 'mint' : 'red'}
                              size="small"
                            />
                          </Box>
                          <Button
                            size="small"
                            variant={adapter.ready ? 'contained' : 'outlined'}
                            disabled={selectedTools.length >= MAX_WIZARD_TOOL_SLOTS}
                            onClick={() => addAdapterSlot(adapter)}
                            data-testid={`add-adapter-${adapter.toolId}`}
                          >
                            {adapter.ready ? 'Add to Plan' : 'Add (Unready)'}
                          </Button>
                        </Box>
                        <Typography variant="caption" color="text.secondary">
                          {adapter.readinessDetail}
                        </Typography>
                        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                          <Chip size="small" label={`Network: ${adapter.networkMode}`} variant="outlined" />
                          {adapter.requiresLlmBroker ? (
                            <Chip size="small" label="Requires LLM Broker" variant="outlined" />
                          ) : null}
                          {adapter.requiresTemporalSidecar ? (
                            <Chip size="small" label="Requires Temporal" variant="outlined" />
                          ) : null}
                          {adapter.pinnedCommitSha ? (
                            <Chip
                              size="small"
                              label={`Commit ${adapter.pinnedCommitSha.slice(0, 8)}`}
                              variant="outlined"
                              sx={{ fontFamily: 'var(--font-mono)' }}
                            />
                          ) : null}
                        </Box>
                      </Box>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader
                  title="Tool Library Profiles"
                  subheader="Imported repositories and their current preparation status"
                  action={
                    <Button component={RouterLink} to="/tools" size="small" variant="outlined">
                      Open Tool Library
                    </Button>
                  }
                />
                <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {libraryLoading ? (
                    <Typography variant="body2" color="text.secondary">
                      Loading Tool Library...
                    </Typography>
                  ) : libraryError ? (
                    <Alert severity="error" icon={<IconAlertTriangle />}>
                      {libraryError}
                    </Alert>
                  ) : libraryTools.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                      No imported tools in Tool Library yet. Import repositories in Tool Library to
                      prepare additional tools.
                    </Typography>
                  ) : (
                    libraryTools.map((tool) => {
                      const prepared = tool.status === 'ready' && tool.isExecutable;
                      const alreadyAdded = selectedTools.some((s) => s.key === `library:${tool.id}`);
                      return (
                        <Box
                          key={tool.id}
                          data-testid={`library-tool-${tool.id}`}
                          sx={(theme) => ({
                            p: '12px 14px',
                            borderRadius: '10px',
                            border: `1px solid ${theme.palette.divider}`,
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '12px',
                            flexWrap: 'wrap',
                          })}
                        >
                          <Box>
                            <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                {tool.effectiveName}
                              </Typography>
                              <StatusBadge
                                label={
                                  prepared
                                    ? 'Prepared (No Adapter)'
                                    : tool.status.replaceAll('_', ' ')
                                }
                                tint="amber"
                                size="small"
                              />
                              {prepared ? (
                                <Chip
                                  label="ADAPTER_NOT_REGISTERED"
                                  size="small"
                                  variant="outlined"
                                  sx={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}
                                />
                              ) : null}
                            </Box>
                            <Typography variant="caption" color="text.secondary">
                              {tool.canonicalRepoUrl}
                            </Typography>
                          </Box>
                          <Button
                            size="small"
                            variant="outlined"
                            disabled={alreadyAdded || selectedTools.length >= MAX_WIZARD_TOOL_SLOTS}
                            onClick={() => addLibraryToolSlot(tool)}
                          >
                            {alreadyAdded ? 'Selected' : 'Add (Unready)'}
                          </Button>
                        </Box>
                      );
                    })
                  )}
                </CardContent>
              </Card>

              <Card data-testid="selected-tools-plan-card">
                <CardHeader
                  title={`Selected Tool Plan (${selectedTools.length}/${MAX_WIZARD_TOOL_SLOTS})`}
                  subheader="Tools execute sequentially when explicitly queued via Checkpoint B"
                />
                <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {selectedTools.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                      No tools selected yet. Select at least one tool above to build a multi-tool
                      run plan, or proceed to create a policy-verified assessment record first.
                    </Typography>
                  ) : (
                    selectedTools.map((slot, index) => (
                      <Box
                        key={slot.key}
                        sx={(theme) => ({
                          p: '10px 12px',
                          borderRadius: '8px',
                          border: `1px solid ${theme.palette.divider}`,
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '10px',
                          flexWrap: 'wrap',
                        })}
                      >
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <Chip label={`#${index + 1}`} size="small" />
                          <Typography variant="body2" sx={{ fontWeight: 600 }}>
                            {slot.displayName}
                          </Typography>
                          <StatusBadge
                            label={slot.ready ? 'Ready' : slot.readinessReasonCode}
                            tint={slot.ready ? 'mint' : 'amber'}
                            size="small"
                          />
                        </Box>
                        <Box sx={{ display: 'flex', gap: '6px' }}>
                          <Button
                            size="small"
                            variant="outlined"
                            disabled={index === 0}
                            onClick={() => moveSlot(index, -1)}
                          >
                            Up
                          </Button>
                          <Button
                            size="small"
                            variant="outlined"
                            disabled={index === selectedTools.length - 1}
                            onClick={() => moveSlot(index, 1)}
                          >
                            Down
                          </Button>
                          <Button
                            size="small"
                            variant="outlined"
                            color="error"
                            onClick={() => removeSlot(slot.key)}
                          >
                            Remove
                          </Button>
                        </Box>
                      </Box>
                    ))
                  )}
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', pt: '6px' }}>
                    <Button variant="outlined" onClick={() => setActiveStep(1)}>
                      Back
                    </Button>
                    <Button variant="contained" onClick={() => setActiveStep(3)}>
                      Continue to Details & Options
                    </Button>
                  </Box>
                </CardContent>
              </Card>
            </Box>
          ) : null}

          {/* STEP 4: ASSESSMENT DETAILS & OPTIONS */}
          {!createdAssessment && activeStep === 3 ? (
            <Card data-testid="wizard-panel-3">
              <CardHeader
                title="Step 4 — Assessment Details & Tool Options"
                subheader="Configure the assessment metadata and per-tool execution options."
              />
              <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <TextField
                  label="Assessment Name"
                  value={assessmentName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setCustomAssessmentName(e.target.value);
                  }}
                  required
                  fullWidth
                  inputProps={{ maxLength: MAX_ASSESSMENT_NAME_LEN }}
                  data-testid="wizard-assessment-name"
                />
                <TextField
                  label="Description (optional)"
                  value={assessmentDescription}
                  onChange={(e) => setAssessmentDescription(e.target.value)}
                  fullWidth
                  multiline
                  rows={3}
                  inputProps={{ maxLength: MAX_ASSESSMENT_DESCRIPTION_LEN }}
                  placeholder="Optional scope notes, test objective, or ticket reference"
                />

                <Alert severity="info" icon={<IconInfoCircle />}>
                  Scheduling mode: <strong>Sequential · Concurrency 1</strong>. Each tool runs in
                  its own isolated container with dedicated egress/broker controls when queued via
                  Checkpoint B.
                </Alert>

                {selectedTools.length > 0 ? (
                  <>
                    <Divider />
                    <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                      Per-Tool Options
                    </Typography>
                    {selectedTools.map((slot, index) => (
                      <Box
                        key={slot.key}
                        sx={(theme) => ({
                          p: '14px',
                          borderRadius: '10px',
                          border: `1px solid ${theme.palette.divider}`,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '12px',
                        })}
                      >
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <Typography variant="body2" sx={{ fontWeight: 600 }}>
                            #{index + 1} {slot.displayName}
                          </Typography>
                          <StatusBadge
                            label={slot.ready ? 'Ready' : slot.readinessReasonCode}
                            tint={slot.ready ? 'mint' : 'amber'}
                            size="small"
                          />
                        </Box>

                        {!slot.ready ? (
                          <Alert severity="warning" icon={<IconAlertTriangle />}>
                            {slot.readinessDetail}
                          </Alert>
                        ) : null}

                        <Box
                          sx={{
                            display: 'grid',
                            gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                            gap: '12px',
                          }}
                        >
                          <TextField
                            label="Timeout (seconds)"
                            type="number"
                            value={slot.timeoutSeconds}
                            onChange={(e) => {
                              const parsed = Number.parseInt(e.target.value, 10);
                              if (!Number.isNaN(parsed)) {
                                updateSlot(slot.key, {
                                  timeoutSeconds: Math.max(
                                    1,
                                    Math.min(slot.maxTimeoutSeconds, parsed),
                                  ),
                                });
                              }
                            }}
                            inputProps={{ min: 1, max: slot.maxTimeoutSeconds }}
                            helperText={`Max ${slot.maxTimeoutSeconds}s`}
                            fullWidth
                          />

                          {slot.toolId === 'mock-scanner' ? (
                            <FormControl fullWidth>
                              <InputLabel id={`scenario-${slot.key}`}>Mock Scenario</InputLabel>
                              <Select
                                labelId={`scenario-${slot.key}`}
                                label="Mock Scenario"
                                value={slot.scenario}
                                onChange={(e) =>
                                  updateSlot(slot.key, {
                                    scenario: e.target.value as SelectedToolSlot['scenario'],
                                  })
                                }
                              >
                                <MenuItem value="baseline">Baseline (simulated findings)</MenuItem>
                                <MenuItem value="empty">Empty (0 findings)</MenuItem>
                                <MenuItem value="fail">Fail (simulate error)</MenuItem>
                              </Select>
                            </FormControl>
                          ) : null}
                        </Box>

                        {slot.toolId === 'mock-scanner' && slot.scenario === 'baseline' ? (
                          <TextField
                            label="Simulated Finding Count"
                            type="number"
                            value={slot.findingCount}
                            onChange={(e) => {
                              const parsed = Number.parseInt(e.target.value, 10);
                              if (!Number.isNaN(parsed)) {
                                updateSlot(slot.key, {
                                  findingCount: Math.max(0, Math.min(25, parsed)),
                                });
                              }
                            }}
                            inputProps={{ min: 0, max: 25 }}
                            helperText="Deterministic simulated findings (0–25)"
                            sx={{ maxWidth: 240 }}
                          />
                        ) : null}

                        {slot.toolId === 'shannon' ? (
                          <FormControlLabel
                            control={
                              <Checkbox
                                checked={slot.exploit}
                                onChange={(e) =>
                                  updateSlot(slot.key, { exploit: e.target.checked })
                                }
                              />
                            }
                            label="Enable exploit verification (off by default; requires explicit authorization)"
                          />
                        ) : null}
                      </Box>
                    ))}
                  </>
                ) : null}

                <Box sx={{ display: 'flex', justifyContent: 'space-between', pt: '6px' }}>
                  <Button variant="outlined" onClick={() => setActiveStep(2)}>
                    Back
                  </Button>
                  <Button variant="contained" onClick={() => setActiveStep(4)}>
                    Review & Submit
                  </Button>
                </Box>
              </CardContent>
            </Card>
          ) : null}

          {/* STEP 5: REVIEW & CREATE */}
          {!createdAssessment && activeStep === 4 ? (
            <Card data-testid="wizard-panel-4">
              <CardHeader
                title="Step 5 — Review & Create Assessment"
                subheader="Confirm configuration before running Checkpoint A."
              />
              <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <Alert severity="info" icon={<IconLock />}>
                  Submitting executes <strong>Checkpoint A</strong> (authoritative policy &amp; live
                  DNS validation) and records an immutable policy snapshot.{' '}
                  <strong>No tool will execute automatically</strong> (
                  <code>allowsExecution = false</code>).
                </Alert>

                {submitError ? (
                  <Alert severity="error" icon={<IconAlertTriangle />} data-testid="submit-assessment-error">
                    {submitError}
                  </Alert>
                ) : null}

                <Box
                  sx={{
                    display: 'grid',
                    gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                    gap: '14px',
                  }}
                >
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Engagement
                    </Typography>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {selectedEngagement?.name ?? '—'}
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Target
                    </Typography>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {selectedTarget ? `${selectedTarget.name} (${selectedTarget.value})` : '—'}
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Assessment Name
                    </Typography>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {assessmentName.trim() || '—'}
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Scheduling Mode
                    </Typography>
                    <Typography variant="body2">Sequential · Concurrency 1</Typography>
                  </Box>
                </Box>

                {assessmentDescription.trim() ? (
                  <Box>
                    <Typography variant="caption" color="text.secondary">
                      Description
                    </Typography>
                    <Typography variant="body2">{assessmentDescription.trim()}</Typography>
                  </Box>
                ) : null}

                <Box>
                  <Typography variant="caption" color="text.secondary">
                    Selected Tools ({selectedTools.length})
                  </Typography>
                  {selectedTools.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                      None selected (you can queue tools later from Assessments).
                    </Typography>
                  ) : (
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '8px', mt: '6px' }}>
                      {selectedTools.map((slot) => (
                        <StatusBadge
                          key={slot.key}
                          label={`${slot.displayName} (${slot.ready ? 'Ready' : slot.readinessReasonCode})`}
                          tint={slot.ready ? 'mint' : 'amber'}
                          size="small"
                        />
                      ))}
                    </Box>
                  )}
                </Box>

                <Box sx={{ display: 'flex', justifyContent: 'space-between', pt: '8px', flexWrap: 'wrap', gap: '10px' }}>
                  <Button variant="outlined" onClick={() => setActiveStep(3)}>
                    Back
                  </Button>
                  <Button
                    variant="contained"
                    color="primary"
                    disabled={isSubmitting || !readiness.canCreateAssessment}
                    onClick={() => void handleCreateAssessment()}
                    data-testid="submit-create-assessment-button"
                  >
                    {isSubmitting
                      ? 'Evaluating Checkpoint A...'
                      : 'Create Assessment (Checkpoint A)'}
                  </Button>
                </Box>
              </CardContent>
            </Card>
          ) : null}
        </Box>

        {/* Right: Persistent Readiness Summary */}
        <Card
          sx={{ position: { lg: 'sticky' }, top: { lg: '24px' } }}
          data-testid="wizard-readiness-summary"
        >
          <CardHeader
            title="Readiness Summary"
            action={
              <StatusBadge label={readiness.label} tint={readinessTint(readiness.kind)} size="small" />
            }
          />
          <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <Typography variant="caption" color="text.secondary">
              {readiness.detail}
            </Typography>
            <Divider />
            <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
              <Typography variant="caption" color="text.secondary">
                Engagement
              </Typography>
              <Typography variant="caption" sx={{ fontWeight: 600, textAlign: 'right' }}>
                {selectedEngagement?.name ?? 'Not selected'}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
              <Typography variant="caption" color="text.secondary">
                Target
              </Typography>
              <Typography variant="caption" sx={{ fontWeight: 600, textAlign: 'right' }}>
                {selectedTarget?.name ?? 'Not selected'}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
              <Typography variant="caption" color="text.secondary">
                Engagement Status
              </Typography>
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                {readiness.engagementIsActive ? 'Active' : selectedEngagement?.status ?? '—'}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
              <Typography variant="caption" color="text.secondary">
                Authorization
              </Typography>
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                {readiness.authorizationRevoked
                  ? 'Revoked'
                  : readiness.hasActiveAuthorization
                    ? 'Within Window'
                    : 'Missing / Expired'}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
              <Typography variant="caption" color="text.secondary">
                Policy Pre-Check
              </Typography>
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                {activePolicyLoading
                  ? 'Checking...'
                  : activePolicyDecision
                    ? activePolicyDecision.outcome.toUpperCase()
                    : '—'}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '8px' }}>
              <Typography variant="caption" color="text.secondary">
                Selected Tools
              </Typography>
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                {selectedTools.length} ({readySelectedTools.length} ready,{' '}
                {blockedSelectedTools.length} blocked)
              </Typography>
            </Box>
            <Divider />
            <Box sx={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Box
                sx={{
                  display: 'inline-flex',
                  color: 'text.secondary',
                  '& svg': { width: 14, height: 14 },
                }}
              >
                <IconLock />
              </Box>
              <Typography variant="caption" color="text.secondary">
                <code>allowsExecution = false</code> until explicit Checkpoint B launch.
              </Typography>
            </Box>
          </CardContent>
        </Card>
      </Box>

      {/* Inline Dialogs */}
      <CreateEngagementDialog
        open={createEngagementOpen}
        isSubmitting={isCreatingEngagement}
        onClose={() => setCreateEngagementOpen(false)}
        onSubmit={handleCreateEngagement}
      />

      <InlineTargetDialog
        open={createTargetOpen}
        isSubmitting={isCreatingTarget}
        onClose={() => setCreateTargetOpen(false)}
        onSubmit={handleCreateTarget}
      />

      <InlineAuthorizationDialog
        open={createAuthOpen}
        isSubmitting={isCreatingAuth}
        onClose={() => setCreateAuthOpen(false)}
        onSubmit={handleCreateAuthorization}
      />
    </Box>
  );
}
