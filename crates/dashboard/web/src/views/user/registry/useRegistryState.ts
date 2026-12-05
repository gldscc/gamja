import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  ApiError,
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
  const [repoImagesData, setRepoImagesData] = React.useState<RegistryQueryResponse | null>(null);
  const [loadingImages, setLoadingImages] = React.useState(false);

  const [selectedRef, setSelectedRef] = React.useState<string | null>(null);
  const [manifestData, setManifestData] = React.useState<RegistryQueryResponse | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<RegistryImage | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetRepo, setMountTargetRepo] = React.useState<string | null>(null);
  const [mountTargetRef, setMountTargetRef] = React.useState<string>('latest');

  const reposReq = useLatestRequest();
  const imagesReq = useLatestRequest();
  const manifestReq = useLatestRequest();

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

  const loadRepoImages = React.useCallback(
    async (repo: string, viewMode: 'tags' | 'manifests') => {
      setLoadingImages(true);
      await imagesReq.run(
        () =>
          getRegistry(
            { repository: repo, manifests: viewMode === 'manifests' },
            { csrf: csrfToken },
          ),
        (res) => setRepoImagesData(res),
        (err) => {
          if (err instanceof ApiError && err.status === 404) {
            toast(t('registry.repo_not_found', { name: repo }), 'error');
          } else {
            toast(t('registry.images_load_failed'), 'error');
          }
          setRepoImagesData(null);
        },
        () => setLoadingImages(false),
      );
    },
    [csrfToken, imagesReq, toast],
  );

  const loadManifestDetail = React.useCallback(
    async (repo: string, reference: string) => {
      setLoadingImages(true);
      await manifestReq.run(
        () => getRegistry({ repository: repo, reference }, { csrf: csrfToken }),
        (res) => setManifestData(res),
        () => {
          toast(t('registry.manifest_load_failed'), 'error');
          setManifestData(null);
        },
        () => setLoadingImages(false),
      );
    },
    [csrfToken, manifestReq, toast],
  );

  React.useEffect(() => {
    void loadRepos('');
  }, [loadRepos]);

  React.useEffect(() => {
    manifestReq.invalidate();
    setSelectedRef(null);
    setManifestData(null);
    if (selectedRepo) {
      void loadRepoImages(selectedRepo, mode);
    } else {
      imagesReq.invalidate();
      setLoadingImages(false);
      setRepoImagesData(null);
    }
  }, [selectedRepo, mode, loadRepoImages, imagesReq, manifestReq]);

  React.useEffect(() => {
    if (selectedRepo && selectedRef) {
      void loadManifestDetail(selectedRepo, selectedRef);
    } else {
      manifestReq.invalidate();
    }
  }, [selectedRepo, selectedRef, loadManifestDetail, manifestReq]);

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
      setDeleteTarget(null);
      if (selectedRef) {
        setSelectedRef(null);
      }
      await loadRepoImages(selectedRepo, mode);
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
    repoImagesData,
    loadingImages,
    selectedRef,
    setSelectedRef,
    manifestData,
    deleteTarget,
    setDeleteTarget,
    mountOpen,
    setMountOpen,
    mountTargetRepo,
    mountTargetRef,
    loadRepos,
    loadRepoImages,
    handleCreateRepo,
    handleDeleteImage,
    openMountFor,
  };
}
