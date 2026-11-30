import * as React from 'react';
import { useToast } from '@/components/shared/ToastProvider';
import { ApiError, createUserRepository, getRegistry, getUserUsage, registryCommand } from '@/lib/api';
import type {
  RegistryImage,
  RegistryQueryResponse,
  UserUsageResponse,
} from '@/lib/types';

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

  const loadRepos = React.useCallback(
    async (prefix = '') => {
      setLoadingRepos(true);
      try {
        const [res, usageRes] = await Promise.all([
          getRegistry({ prefix }, { csrf: csrfToken }),
          getUserUsage().catch(() => null),
        ]);
        setRepoData(res);
        setUsage(usageRes);
        const repos = (res.items ?? []).filter((x): x is string => typeof x === 'string');
        onReposLoaded?.(repos);
      } catch {
        toast('Failed to load OCI registry.', 'error');
      } finally {
        setLoadingRepos(false);
      }
    },
    [csrfToken, onReposLoaded, toast],
  );

  const loadRepoImages = React.useCallback(
    async (repo: string, viewMode: 'tags' | 'manifests') => {
      setLoadingImages(true);
      try {
        const res = await getRegistry(
          { repository: repo, manifests: viewMode === 'manifests' },
          { csrf: csrfToken },
        );
        setRepoImagesData(res);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          toast(`Repository ${repo} not found.`, 'error');
        } else {
          toast('Failed to load repository images.', 'error');
        }
        setRepoImagesData(null);
      } finally {
        setLoadingImages(false);
      }
    },
    [csrfToken, toast],
  );

  const loadManifestDetail = React.useCallback(
    async (repo: string, reference: string) => {
      setLoadingImages(true);
      try {
        const res = await getRegistry({ repository: repo, reference }, { csrf: csrfToken });
        setManifestData(res);
      } catch {
        toast('Failed to load manifest details.', 'error');
        setManifestData(null);
      } finally {
        setLoadingImages(false);
      }
    },
    [csrfToken, toast],
  );

  React.useEffect(() => {
    void loadRepos('');
  }, [loadRepos]);

  React.useEffect(() => {
    setSelectedRef(null);
    setManifestData(null);
    if (selectedRepo) {
      void loadRepoImages(selectedRepo, mode);
    } else {
      setRepoImagesData(null);
    }
  }, [selectedRepo, mode, loadRepoImages]);

  React.useEffect(() => {
    if (selectedRepo && selectedRef) {
      void loadManifestDetail(selectedRepo, selectedRef);
    }
  }, [selectedRepo, selectedRef, loadManifestDetail]);

  async function handleCreateRepo(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newRepoName.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    try {
      await createUserRepository(trimmed, csrfToken);
      setCreateRepoOpen(false);
      setNewRepoName('');
      toast(`Repository ${trimmed} created.`, 'success');
      await loadRepos(prefixInput);
    } catch {
      toast('Failed to create repository.', 'error');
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
      toast(`Deleted ${deleteTarget.reference}.`, 'success');
      setDeleteTarget(null);
      if (selectedRef) {
        setSelectedRef(null);
      }
      await loadRepoImages(selectedRepo, mode);
    } catch {
      toast('Failed to delete image reference.', 'error');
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
