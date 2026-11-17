import gzip,hashlib,importlib.util,io,json,pathlib,tarfile,tempfile,unittest
spec=importlib.util.spec_from_file_location('make_fixture',pathlib.Path(__file__).with_name('make_fixture.py'));fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
class Fixture(unittest.TestCase):
 def test_deterministic_layout_digest_diff_id_and_docker_archive(self):
  with tempfile.TemporaryDirectory()as temporary:
   root=pathlib.Path(temporary);first=fixture.create(root/'one');second=fixture.create(root/'two');self.assertEqual(first,second)
   for relative in ['oci-layout','index.json','docker-archive.tar','expected.json']:self.assertEqual((root/'one'/relative).read_bytes(),(root/'two'/relative).read_bytes())
   blobs=root/'one/blobs/sha256'
   for blob in blobs.iterdir():self.assertEqual(hashlib.sha256(blob.read_bytes()).hexdigest(),blob.name)
   layer=(blobs/first['layer_digest'].split(':')[1]).read_bytes();raw=gzip.decompress(layer);self.assertEqual(fixture.digest(raw),first['diff_id'])
   with tarfile.open(fileobj=io.BytesIO(raw))as archive:self.assertEqual(archive.getnames(),['marker.txt']);self.assertEqual(archive.extractfile('marker.txt').read().decode(),first['marker'])
   with tarfile.open(root/'one/docker-archive.tar')as archive:
    manifest=json.load(archive.extractfile('manifest.json'))[0];config=json.load(archive.extractfile(manifest['Config']));self.assertEqual(config['rootfs']['diff_ids'],[first['diff_id']]);self.assertEqual(archive.extractfile(manifest['Layers'][0]).read(),raw)
   with self.assertRaises(FileExistsError):fixture.create(root/'one')
if __name__=='__main__':unittest.main()
