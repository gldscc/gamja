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

export function VolumeK8sYamlCards({ volume }: VolumeK8sYamlCardsProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const scName = volume.storage_class || 'gamja-block';
  const pvcName = volume.pvc_name || volume.id;
  const capGiB = Math.max(1, Math.round((volume.capacity_bytes || 10 * 1024 ** 3) / 1024 ** 3));

  const storageClassYaml = `apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: ${scName}
provisioner: block.csi.gamja.io
allowVolumeExpansion: true
volumeBindingMode: WaitForFirstConsumer
parameters:
  tier: ${volume.tier || 'hot'}`;

  const pvcYaml = `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${pvcName}
  namespace: ${volume.namespace || 'default'}
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: ${scName}
  resources:
    requests:
      storage: ${capGiB}Gi`;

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
