use super::*;
impl Gateway {
    pub async fn serve(
        &self,
        listener: TcpListener,
        shutdown: impl std::future::Future<Output = ()> + Send,
    ) -> DomainResult<()> {
        let slots = Arc::new(Semaphore::new(self.state.config.max_connections));
        let mut tasks = tokio::task::JoinSet::new();
        let (stopping, _) = tokio::sync::watch::channel(false);
        tokio::pin!(shutdown);
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        let mut maintenance: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            tokio::select! {
                _=&mut shutdown=>break,
                _=cleanup.tick()=>{
                    if maintenance.as_ref().is_some_and(|task|task.is_finished())&&let Some(task)=maintenance.take(){let _=task.await;}
                    // Never queue background work behind foreground workers or stall accept.
                    if maintenance.is_none()&&self.state.workers.available_permits()==self.state.config.storage_workers
                        &&let Ok(permit)=self.state.workers.clone().try_acquire_owned(){
                        let state=self.state.clone();
                        maintenance=Some(tokio::task::spawn_blocking(move||{
                            let _permit=permit;
                            let state=state;
                            let _=crate::upload::cleanup(&state,16).and_then(|_|crate::manifest::cleanup(&state,16));
                        }));
                    }
                },
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                accepted=listener.accept(),if tasks.len()<self.state.config.max_connections=>{
                    let(socket,peer)=accepted?;
                    let Ok(permit)=slots.clone().try_acquire_owned()else{continue};
                    socket.set_nodelay(true)?;
                    let gateway=self.clone();
                    let mut stopping=stopping.subscribe();
                    tasks.spawn(async move{
                        let _permit=permit;
                        let timeout=gateway.state.config.request_timeout;
                        let deadline=tokio::time::Instant::now()+timeout;
                        // One HTTP/1 request per connection; this owner survives response EOF.
                        let lifetime=Arc::new(Mutex::new(None));
                        let handler_lifetime=lifetime.clone();
                        let service=service_fn(move|request|{
                            let gateway=gateway.clone();
                            let lifetime=handler_lifetime.clone();
                            async move{Ok::<_,std::convert::Infallible>(gateway.handle(request,peer.ip(),deadline,lifetime).await)}
                        });
                        let mut builder=hyper::server::conn::http1::Builder::new();
                        builder.keep_alive(false).max_headers(64).max_buf_size(64*1024).timer(TokioTimer::new()).header_read_timeout(timeout);
                        let connection=builder.serve_connection(TokioIo::new(socket),service);
                        tokio::pin!(connection);
                        tokio::select! {
                            _=tokio::time::sleep_until(deadline)=>{},
                            result=&mut connection=>{let _=result;},
                            _=stopping.changed()=>{
                                connection.as_mut().graceful_shutdown();
                                let _=tokio::time::timeout_at(deadline,&mut connection).await;
                            },
                        }
                        drop(lifetime);
                    });
                }
            }
        }
        drop(listener);
        let _ = stopping.send(true);
        if tokio::time::timeout(self.state.config.request_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        if let Some(mut task) = maintenance
            && tokio::time::timeout(self.state.config.request_timeout, &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
        // A started blocking job retains its worker permit; quiesce waits the actual work.
        Ok(())
    }
    /// Call after listener shutdown; started blocking work retains its worker lease on cancellation.
    pub async fn quiesce(&self, timeout: Duration) -> DomainResult<()> {
        self.state.closed.store(true, Ordering::Release);
        tokio::time::timeout(timeout, async {
            let _requests = self
                .state
                .requests
                .clone()
                .acquire_many_owned(self.state.config.max_active_requests as u32)
                .await;
            let _workers = self
                .state
                .workers
                .clone()
                .acquire_many_owned(self.state.config.storage_workers as u32)
                .await;
        })
        .await
        .map_err(|_| model::Error::ResourceExhausted("registry workers did not drain".into()))
    }
    async fn handle(
        &self,
        request: Request<Incoming>,
        peer: std::net::IpAddr,
        deadline: tokio::time::Instant,
        lifetime: Arc<Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>,
    ) -> Reply {
        if self.state.closed.load(Ordering::Acquire) {
            return Error::busy().response();
        }
        // HTTP/1 has one service future per accepted connection, so this FIFO has at most
        // max_connections waiters. No application body is polled before acquiring the permit.
        let permit =
            match tokio::time::timeout_at(deadline, self.state.requests.clone().acquire_owned())
                .await
            {
                Ok(Ok(permit)) if tokio::time::Instant::now() < deadline => permit,
                Ok(Err(_)) => return Error::busy().response(),
                _ => {
                    return Error::new(408, "UNKNOWN", "registry admission deadline exceeded")
                        .response();
                }
            };
        if self.state.closed.load(Ordering::Acquire) {
            return Error::busy().response();
        }
        *lifetime.lock().unwrap_or_else(|e| e.into_inner()) = Some(permit);
        match tokio::time::timeout_at(deadline, router::route(self, request, peer)).await {
            Ok(Ok(reply)) => wire::hold(reply, lifetime),
            Ok(Err(error)) => wire::hold(error.response(), lifetime),
            Err(_) => wire::hold(
                Error::new(408, "UNKNOWN", "registry request deadline exceeded").response(),
                lifetime,
            ),
        }
    }
}

#[cfg(test)]
mod tests;
