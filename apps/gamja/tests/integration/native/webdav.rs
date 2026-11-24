#[test]
fn webdav_oidc_rbac_atomic_files_locks_and_native_nfs_share_one_tree() {
    let idp = Idp::new();
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    drop(pool::Pool::create_image(&image, 128 << 20, volume::Limits::default()).unwrap());
    let config = root.path().join("native.toml");
    let socket = root.path().join("run/native.sock");
    fs::write(&config,format!("devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=15\n[endpoints]\npublic_origin=\"http://127.0.0.1:33333\"\n[auth]\nbind=\"127.0.0.1:0\"\nallow_insecure_loopback=true\n[auth.oidc]\nissuer={:?}\nclient_id=\"native-console\"\nallowed_algorithms=[\"EdDSA\"]\n[auth.rbac]\npolicy_csv='''g, groups:operators, role:dav\np, role:dav, shares, get, dataset-7, allow\np, role:dav, files, *, dataset-7/*, allow\np, role:dav, files, *, dataset-7/private/*, deny\n'''\n[console]\nenabled=false\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\ncreate=true\nroot_uid=1000\nroot_gid=1000\nroot_mode=509\n",idp.issuer)).unwrap();
    let mut owner = spawn_owner(&config, None);
    let ready = wait_ready(&mut owner, &socket);
    let address = ready.auth.unwrap();
    let token = idp.token();
    let mut persistent_lock = String::new();
    let mut dav_password = String::new();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let client=reqwest::Client::new();let base=format!("http://{address}/dav/dataset-7");
        let call=|method:&str,path:&str|client.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(),format!("{base}{path}")).bearer_auth(&token);
        assert_eq!(client.get(format!("{base}/")).send().await.unwrap().status(),401);
        let issued=client.post(format!("http://{address}/auth/dav/credentials")).bearer_auth(&token).send().await.unwrap();assert_eq!(issued.status(),200);let issued:serde_json::Value=serde_json::from_str(&issued.text().await.unwrap()).unwrap();dav_password=issued["password"].as_str().unwrap().to_owned();assert_eq!(dav_password.len(),48);
        assert_eq!(call("OPTIONS","/").send().await.unwrap().status(),200);
        let r=call("PUT","/persistent").body("DAV initial bytes").send().await.unwrap();assert_eq!(r.status(),201,"{}",r.text().await.unwrap());
        assert_eq!(read_nfs(ready.nfs.unwrap()).1,b"DAV initial bytes");
        let r=call("GET","/persistent").send().await.unwrap();assert_eq!(r.status(),200);let etag=r.headers()["etag"].to_str().unwrap().to_owned();assert_eq!(r.headers()["content-disposition"],"attachment");assert!(r.headers()["content-security-policy"].to_str().unwrap().contains("sandbox"));assert_eq!(r.text().await.unwrap(),"DAV initial bytes");
        let r=call("GET","/persistent").header("range","bytes=4-10").send().await.unwrap();assert_eq!(r.status(),206);assert_eq!(r.text().await.unwrap(),"initial");
        assert_eq!(call("PUT","/persistent").header("if-match","\"wrong\"").body("must not publish").send().await.unwrap().status(),412);
        assert_eq!(call("PUT","/persistent").header("if-none-match","*").body("must not publish").send().await.unwrap().status(),412);
        let r=call("PUT","/persistent").header("if-match",&etag).body("updated").send().await.unwrap();assert_eq!(r.status(),204,"{}",r.text().await.unwrap());
        assert_eq!(call("MKCOL","/docs").send().await.unwrap().status(),201);
        let r=call("COPY","/persistent").header("destination","http://127.0.0.1:33333/dav/dataset-7/docs/copied").send().await.unwrap();assert!(r.status().is_success(),"{}",r.text().await.unwrap());
        assert_eq!(call("GET","/docs/copied").send().await.unwrap().text().await.unwrap(),"updated");
        assert_eq!(call("PUT","/existing").body("prior").send().await.unwrap().status(),201);
        let r=call("COPY","/persistent").header("destination","http://127.0.0.1:33333/dav/dataset-7/existing").send().await.unwrap();assert!(r.status().is_success(),"{}",r.text().await.unwrap());assert_eq!(call("GET","/existing").send().await.unwrap().text().await.unwrap(),"updated");
        let r=call("MOVE","/docs/copied").header("destination","http://127.0.0.1:33333/dav/dataset-7/docs/moved").send().await.unwrap();assert!(r.status().is_success(),"{}",r.text().await.unwrap());assert_eq!(call("GET","/docs/copied").send().await.unwrap().status(),404);
        let r=call("COPY","/persistent").header("destination","https://elsewhere.test/dav/dataset-7/stolen").send().await.unwrap();assert_eq!(r.status(),502);
        assert_eq!(call("MKCOL","/private").send().await.unwrap().status(),201);
        assert_eq!(call("PUT","/private/secret").body("no").send().await.unwrap().status(),403);
        let listing=call("PROPFIND","/").header("depth","1").send().await.unwrap();assert_eq!(listing.status(),207);let xml=listing.text().await.unwrap();assert!(xml.contains("persistent"));assert!(!xml.contains("private"));
        assert_eq!(call("PROPFIND","/").header("depth","infinity").send().await.unwrap().status(),403);
        let body="<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>editor</D:owner></D:lockinfo>";
        let r=call("LOCK","/persistent").header("content-type","application/xml").header("timeout","Second-120").body(body).send().await.unwrap();assert_eq!(r.status(),200,"{}",r.text().await.unwrap());let lock=r.headers()["lock-token"].to_str().unwrap().to_owned();
        assert_eq!(call("PUT","/persistent").body("blocked").send().await.unwrap().status(),423);
        let r=call("PUT","/persistent").header("if",format!("({lock})")).body("under lock").send().await.unwrap();assert_eq!(r.status(),204,"{}",r.text().await.unwrap());
        assert_eq!(call("UNLOCK","/persistent").header("lock-token",&lock).send().await.unwrap().status(),204);
        for password in [&token, &dav_password] {
            let response=client.get(format!("{base}/persistent")).basic_auth("oidc",Some(password)).send().await.unwrap();
            assert_eq!(response.status(),200);
            assert_eq!(response.text().await.unwrap(),"under lock");
        }
        assert_eq!(client.get(format!("{base}/persistent")).bearer_auth(idp.token_exp(1)).send().await.unwrap().status(),401);
        // Truncated PUT never publishes a new namespace entry.
        {
            let mut socket=std::net::TcpStream::connect(address).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            write!(socket,"PUT /dav/dataset-7/interrupted HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort").unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response=Vec::new();
            socket.read_to_end(&mut response).unwrap();
        }
        assert_eq!(call("GET","/interrupted").send().await.unwrap().status(),404);
        // Expect:100-continue synchronizes after DAV open, rather than relying on sleeps.
        {
            let (handle,_) = read_nfs(ready.nfs.unwrap());
            let mut socket=std::net::TcpStream::connect(address).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(socket,"PUT /dav/dataset-7/persistent HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nContent-Length: 8\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
            let mut interim=Vec::new();let mut byte=[0];
            while !interim.ends_with(b"\r\n\r\n") {socket.read_exact(&mut byte).unwrap();interim.push(byte[0]);assert!(interim.len()<1024);}
            assert!(interim.starts_with(b"HTTP/1.1 100"),"{}",String::from_utf8_lossy(&interim));
            socket.write_all(b"pend").unwrap();
            // A previous canceled transfer can still own its slot while its close worker exits.
            // Keep this PUT incomplete while waiting for the concurrent read to get a slot.
            let r=tokio::time::timeout(Duration::from_secs(2),async {
                loop {
                    let r=call("GET","/persistent").send().await.unwrap();
                    if r.status()!=507 { break r; }
                    r.bytes().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }).await.unwrap();
            assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
            let before=r.headers()["etag"].to_str().unwrap().to_owned();assert_eq!(r.text().await.unwrap(),"under lock");
            let mut ops=nfs::wire::Encoder::default();ops.u32(22);ops.opaque(&handle);ops.u32(38);ops.fixed(&[0;16]);ops.u64(0);ops.u32(2);ops.opaque(b"NFSW");
            let result=nfs_call(ready.nfs.unwrap(),&ops.bytes,2);let mut d=nfs::wire::Decoder::new(&result);assert_eq!(d.u32().unwrap(),0);
            let r=call("GET","/persistent").send().await.unwrap();let changed=r.headers()["etag"].to_str().unwrap().to_owned();assert_ne!(before,changed);assert_eq!(r.text().await.unwrap(),"NFSWr lock");
            socket.write_all(b"ing!").unwrap();let mut response=String::new();socket.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 412"),"{response}");
            assert_eq!(call("GET","/persistent").send().await.unwrap().text().await.unwrap(),"NFSWr lock");
        }
        let property="<D:propertyupdate xmlns:D=\"DAV:\" xmlns:T=\"urn:gamja:test\"><D:set><D:prop><T:color>blue &amp; green</T:color></D:prop></D:set></D:propertyupdate>";
        let r=call("PROPPATCH","/persistent").header("content-type","application/xml").body(property).send().await.unwrap();assert_eq!(r.status(),207);let text=r.text().await.unwrap();assert!(text.contains("200 OK"),"{text}");
        let query="<D:propfind xmlns:D=\"DAV:\" xmlns:T=\"urn:gamja:test\"><D:prop><T:color/></D:prop></D:propfind>";
        let text=call("PROPFIND","/persistent").header("depth","0").body(query).send().await.unwrap().text().await.unwrap();assert!(text.contains("blue &amp; green"),"{text}");
        let atomic="<D:propertyupdate xmlns:D=\"DAV:\" xmlns:T=\"urn:gamja:test\"><D:set><D:prop><T:color>must not persist</T:color><D:getetag>protected</D:getetag></D:prop></D:set></D:propertyupdate>";
        let text=call("PROPPATCH","/persistent").body(atomic).send().await.unwrap().text().await.unwrap();assert!(text.contains("403 Forbidden")&&text.contains("424 Failed Dependency"),"{text}");
        let text=call("PROPFIND","/persistent").header("depth","0").body(query).send().await.unwrap().text().await.unwrap();assert!(text.contains("blue &amp; green"));
        for name in ["source-tree","source-tree/nested","target-tree"] {assert_eq!(call("MKCOL",&format!("/{name}")).send().await.unwrap().status(),201);}
        assert_eq!(call("PUT","/source-tree/nested/new.txt").body("collection payload").send().await.unwrap().status(),201);assert_eq!(call("PUT","/target-tree/old.txt").body("original target").send().await.unwrap().status(),201);
        assert_eq!(call("PROPPATCH","/source-tree").body(property).send().await.unwrap().status(),207);
        let destination="http://127.0.0.1:33333/dav/dataset-7/target-tree";
        assert_eq!(call("COPY","/source-tree").header("destination",destination).header("overwrite","F").send().await.unwrap().status(),412);
        assert_eq!(call("GET","/target-tree/old.txt").send().await.unwrap().text().await.unwrap(),"original target");
        let r=call("COPY","/source-tree").header("destination",destination).send().await.unwrap();let status=r.status();let text=r.text().await.unwrap();assert!(status.is_success(),"{status} {text}");
        assert_eq!(call("GET","/target-tree/old.txt").send().await.unwrap().status(),404);assert_eq!(call("GET","/target-tree/nested/new.txt").send().await.unwrap().text().await.unwrap(),"collection payload");
        let text=call("PROPFIND","/target-tree").header("depth","0").body(query).send().await.unwrap().text().await.unwrap();assert!(text.contains("blue &amp; green"),"{text}");
        let r=call("MOVE","/source-tree").header("destination",destination).send().await.unwrap();let status=r.status();let text=r.text().await.unwrap();assert!(status.is_success(),"{status} {text}");assert_eq!(call("GET","/source-tree/nested/new.txt").send().await.unwrap().status(),404);assert_eq!(call("GET","/target-tree/nested/new.txt").send().await.unwrap().text().await.unwrap(),"collection payload");
        assert_eq!(call("DELETE","/docs").send().await.unwrap().status(),204);
        assert_eq!(call("GET","/docs/moved").send().await.unwrap().status(),404);
        assert_eq!(call("DELETE","/").send().await.unwrap().status(),403);
        let r=call("LOCK","/persistent").header("content-type","application/xml").header("timeout","Second-120").body(body).send().await.unwrap();assert_eq!(r.status(),200);persistent_lock=r.headers()["lock-token"].to_str().unwrap().into();
    });
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
    let mut owner = spawn_owner(&config, None);
    let next = wait_ready(&mut owner, &socket);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let client = reqwest::Client::new();
            let url = format!("http://{}/dav/dataset-7/persistent", next.auth.unwrap());
            assert_eq!(
                client
                    .put(&url)
                    .bearer_auth(&token)
                    .body("blocked after restart")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                423
            );
            assert_eq!(
                client
                    .request(reqwest::Method::from_bytes(b"UNLOCK").unwrap(), &url)
                    .bearer_auth(&token)
                    .header("lock-token", &persistent_lock)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                204
            );
        });
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
    let source = fs::read_to_string(&config).unwrap().replace(
        "p, role:dav, files, *, dataset-7/*, allow",
        "p, role:dav, files, *, dataset-7/*, allow\np, role:dav, files, put, dataset-7/*, deny",
    );
    fs::write(&config, source).unwrap();
    let mut owner = spawn_owner(&config, None);
    let next = wait_ready(&mut owner, &socket);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let client = reqwest::Client::new();
            let url = format!("http://{}/dav/dataset-7/persistent", next.auth.unwrap());
            assert_eq!(
                client
                    .get(&url)
                    .bearer_auth(&token)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            assert_eq!(
                client
                    .put(&url)
                    .bearer_auth(&token)
                    .body("RBAC revoked")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                403
            );

            assert_eq!(
                client
                    .put(&url)
                    .basic_auth("oidc", Some(&dav_password))
                    .body("revoked short credential")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                403
            );
        });
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
}
