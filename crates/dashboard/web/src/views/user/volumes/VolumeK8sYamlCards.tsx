import { Copy } from 'lucide-react';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import type { UserVolume } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface VolumeK8sYamlCardsProps {
  volume: UserVolume;
}

const K8S_BINARY_UNITS = [
  { suffix: 'Pi', factor: 1024 ** 5 },
  { suffix: 'Ti', factor: 1024 ** 4 },
  { suffix: 'Gi', factor: 1024 ** 3 },
  { suffix: 'Mi', factor: 1024 ** 2 },
  { suffix: 'Ki', factor: 1024 },
] as const;

export function formatK8sStorageQuantity(bytes: number): string | null {
  if (!Number.isSafeInteger(bytes) || bytes <= 0) {
    return null;
  }
  for (const { suffix, factor } of K8S_BINARY_UNITS) {
    if (bytes % factor === 0) {
      return `${bytes / factor}${suffix}`;
    }
  }
  return String(bytes);
}

function optionalYamlScalar(
  value: string | null | undefined,
  placeholder: string,
  fieldName: string,
): string {
  const trimmed = value?.trim();
  return trimmed ? trimmed : `${placeholder} # placeholder: ${fieldName} not reported`;
}

export function buildVolumeStorageClassYaml(volume: UserVolume): string {
  const scName = optionalYamlScalar(volume.storage_class, 'gamja-block', 'storage_class');
  const tier = optionalYamlScalar(volume.tier, 'hot', 'tier');

  return `apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: ${scName}
provisioner: block.csi.gamja.io
allowVolumeExpansion: true
volumeBindingMode: WaitForFirstConsumer
parameters:
  tier: ${tier}`;
}

export function buildVolumePvcYaml(volume: UserVolume): string {
  const pvcName = optionalYamlScalar(volume.pvc_name, volume.id, 'pvc_name');
  const namespace = optionalYamlScalar(volume.namespace, 'default', 'namespace');
  const scName = optionalYamlScalar(volume.storage_class, 'gamja-block', 'storage_class');

  const reportedVolumeMode = volume.volume_mode?.trim();
  const volumeModeLine = reportedVolumeMode
    ? `  volumeMode: ${reportedVolumeMode}`
    : '  # volumeMode: omitted by volume metadata (Kubernetes defaults to Filesystem)';

  const reportedAccessModes = (volume.access_modes ?? [])
    .map((mode) => mode.trim())
    .filter((mode) => mode.length > 0);
  const accessModesBlock =
    reportedAccessModes.length > 0
      ? reportedAccessModes.map((mode) => `    - ${mode}`).join('\n')
      : '    - ReadWriteOnce # placeholder: access_modes not reported';

  const storageQuantity =
    formatK8sStorageQuantity(volume.capacity_bytes) ??
    '10Gi # placeholder: capacity_bytes not reported';

  return `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${pvcName}
  namespace: ${namespace}
spec:
${volumeModeLine}
  accessModes:
${accessModesBlock}
  storageClassName: ${scName}
  resources:
    requests:
      storage: ${storageQuantity}`;
}

export function VolumeK8sYamlCards({ volume }: VolumeK8sYamlCardsProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const storageClassYaml = buildVolumeStorageClassYaml(volume);
  const pvcYaml = buildVolumePvcYaml(volume);

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t('volumes.sc_yaml')}</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(storageClassYaml, {
                onSuccess: () => toast(t('volumes.sc_copied')),
              })
            }
            icon={Copy}
          >
            {t('user.copy')}
          </Button>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-2xs text-ink">
            {storageClassYaml}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('volumes.pvc_yaml')}</CardTitle>
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void copy(pvcYaml, { onSuccess: () => toast(t('volumes.pvc_copied')) })
            }
            icon={Copy}
          >
            {t('user.copy')}
          </Button>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border border-line-soft bg-canvas p-3 font-code text-2xs text-ink">
            {pvcYaml}
          </pre>
        </CardContent>
      </Card>
    </div>
  );
}
