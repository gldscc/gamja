import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useResource } from '@/hooks/useResource';
import {
  createUserRepository,
  getRegistry,
  getUserUsage,
  registryCommand,
  settle,
  toError,
} from '@/lib/api';
import type {
  RegistryImage,
  RegistryQueryResponse,
  UserUsageResponse,
} from '@/lib/types';
import { t } from '@/lib/i18n';

export function useRegistryState({
  csrfToken,
  selectedRepo,
  onReposLoaded,
}: {
  csrfToken: string;
  selectedRepo: string | null;
  onReposLoaded?: (repos: string[]) => void;
}) {
  const { toast } = useToast();

  const [repoData, setRepoData] = React.useState<RegistryQueryResponse | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [prefixInput, setPrefixInput] = React.useState('');
  const [loadingRepos, setLoadingRepos] = React.useState(true);
  const [reposError, setReposError] = React.useState<Error | null>(null);
  const [reposUpdatedAt, setReposUpdatedAt] = React.useState<number | null>(null);
  const [usageError, setUsageError] = React.useState<Error | null>(null);

  const [createRepoOpen, setCreateRepoOpen] = React.useState(false);
  const [newRepoName, setNewRepoName] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  const [mode, setMode] = React.useState<'tags' | 'manifests'>('tags');
  const [selectedManifestScope, setSelectedManifestScope] = React.useState<{
    repo: string;
    mode: 'tags' | 'manifests';
    ref: string;
  } | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<RegistryImage | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetRepo, setMountTargetRepo] = React.useState<string | null>(null);
  const [mountTargetRef, setMountTargetRef] = React.useState<string>('latest');

  const reposReq = useLatestRequest();

  const activeSelection =
    selectedManifestScope &&
    selectedManifestScope.repo === selectedRepo &&
    selectedManifestScope.mode === mode
      ? selectedManifestScope
      : null;
  // Retire the previous selection before rendering a new repository or mode.
  // Merely masking it would revive the old manifest on A -> B -> A.
  if (selectedManifestScope !== activeSelection) setSelectedManifestScope(activeSelection);
  const selectedRef = activeSelection?.ref ?? null;

  const setSelectedRef = React.useCallback(
    (ref: string | null) => {
      if (!ref || !selectedRepo) {
        setSelectedManifestScope(null);
      } else {
        setSelectedManifestScope({ repo: selectedRepo, mode, ref });
      }
    },
    [selectedRepo, mode],
  );

  const loadRepos = React.useCallback(
    async (prefix = '') => {
      setLoadingRepos(true);
      await reposReq.run(
        () =>
          Promise.all([
            getRegistry({ prefix }, { csrf: csrfToken }),
            settle(getUserUsage()),
          ]),
        ([res, usageRes]) => {
          setRepoData(res);
          setReposError(null);
          setReposUpdatedAt(Date.now());
          if (usageRes.ok) setUsage(usageRes.value);
          setUsageError(usageRes.ok ? null : usageRes.error);
          const repos = (res.items ?? []).filter((x): x is string => typeof x === 'string');
          onReposLoaded?.(repos);
        },
        (err) => setReposError(toError(err)),
        () => setLoadingRepos(false),
      );
    },
    [csrfToken, onReposLoaded, reposReq],
  );

  const repositoryScopePrefix = selectedRepo ? `${selectedRepo}\0` : '';
  const imagesKey = selectedRepo ? `${repositoryScopePrefix}${mode}` : '';
  const imagesResource = useResource<RegistryQueryResponse | null>(
    async () => {
      if (!selectedRepo) return null;
      return getRegistry(
        { repository: selectedRepo, manifests: mode === 'manifests' },
        { csrf: csrfToken },
      );
    },
    [csrfToken],
    { key: imagesKey },
  );

  const manifestKey = selectedRepo && selectedRef ? `${repositoryScopePrefix}${selectedRef}` : '';
  const manifestResource = useResource<RegistryQueryResponse | null>(
    async () => {
      if (!selectedRepo || !selectedRef) return null;
      return getRegistry(
        { repository: selectedRepo, reference: selectedRef },
        { csrf: csrfToken },
      );
    },
    [csrfToken],
    { key: manifestKey },
  );

  React.useEffect(() => {
    void loadRepos('');
  }, [loadRepos]);

  async function handleCreateRepo(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newRepoName.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    try {
      await createUserRepository(trimmed, csrfToken);
      setCreateRepoOpen(false);
      setNewRepoName('');
      toast(t('registry.repo_created', { name: trimmed }), 'success');
      await loadRepos(prefixInput);
    } catch {
      toast(t('registry.repo_create_failed'), 'error');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteImage() {
    if (!selectedRepo || !deleteTarget || busy) return;
    setBusy(true);
    try {
      await registryCommand(
        {
          operation: 'delete',
          repository: selectedRepo,
          reference: deleteTarget.reference,
          revision: deleteTarget.revision,
        },
        csrfToken,
      );
      toast(t('registry.ref_deleted', { ref: deleteTarget.reference }), 'success');
      setDeleteTarget((current) => (current === deleteTarget ? null : current));
      // Retire the deleted reference even if it was reopened while the command was pending.
      setSelectedManifestScope((current) =>
        current?.repo === selectedRepo && current.ref === deleteTarget.reference ? null : current,
      );
      // A deletion affects this repository in either list mode, even after navigation.
      await imagesResource.scope.invalidate((key) => key?.startsWith(repositoryScopePrefix) ?? false);
    } catch {
      toast(t('registry.ref_delete_failed'), 'error');
    } finally {
      setBusy(false);
    }
  }

  function openMountFor(repo: string, reference = 'latest') {
    setMountTargetRepo(repo);
    setMountTargetRef(reference);
    setMountOpen(true);
  }

  return {
    repoData,
    usage,
    usageError,
    reposError,
    reposUpdatedAt,
    prefixInput,
    setPrefixInput,
    loadingRepos,
    createRepoOpen,
    setCreateRepoOpen,
    newRepoName,
    setNewRepoName,
    busy,
    mode,
    setMode,
    imagesResource,
    selectedRef,
    setSelectedRef,
    manifestResource,
    deleteTarget,
    setDeleteTarget,
    mountOpen,
    setMountOpen,
    mountTargetRepo,
    mountTargetRef,
    loadRepos,
    handleCreateRepo,
    handleDeleteImage,
    openMountFor,
  };
}
