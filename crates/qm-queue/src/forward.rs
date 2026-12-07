//! Reenvíos por buzón hacia la cola: los destinos locales van por la ruta `local` y los remotos por el relevo que
//! corresponde a la cuenta que reenvía (que es el remitente del sobre).

use std::sync::Arc;

use qm_smtp::forward::{BoxFuture, Forward};
use qm_store::{Store, queries};

use crate::queue::{NewMessage, Queue};
use crate::submission::Routes;

pub struct QueueForwarder {
    store: Store,
    queue: Arc<Queue>,
    routes: Routes,
}

impl QueueForwarder {
    pub fn new(store: Store, queue: Arc<Queue>, routes: Routes) -> Self {
        QueueForwarder {
            store,
            queue,
            routes,
        }
    }

    async fn run(&self, from: &str, to: &[String], message: Vec<u8>) -> Result<(), String> {
        let list = to.to_vec();
        let locality: Vec<(String, bool)> = self
            .store
            .read_async(move |c| {
                list.into_iter()
                    .map(|a| {
                        let d = a
                            .rsplit_once('@')
                            .map(|x| x.1.to_string())
                            .unwrap_or_default();
                        Ok((a, queries::is_local_domain(c, &d)?))
                    })
                    .collect()
            })
            .await
            .map_err(|e| format!("almacén: {e}"))?;
        let local: Vec<String> = locality
            .iter()
            .filter(|x| x.1)
            .map(|x| x.0.clone())
            .collect();
        let remote: Vec<String> = locality
            .iter()
            .filter(|x| !x.1)
            .map(|x| x.0.clone())
            .collect();
        let mut batches = Vec::new();
        if !remote.is_empty() {
            let route = self
                .routes
                .for_sender(from)
                .ok_or_else(|| format!("no hay ruta de salida para {from}"))?;
            batches.push((route, remote));
        }
        if !local.is_empty() {
            batches.push(("local".to_string(), local));
        }
        for (route, rcpts) in batches {
            let q = self.queue.clone();
            let m = NewMessage {
                route,
                sender: Some(from.to_string()),
                rcpts,
                body: message.clone(),
            };
            tokio::task::spawn_blocking(move || q.enqueue(m))
                .await
                .map_err(|_| "tarea".to_string())?
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

impl Forward for QueueForwarder {
    fn forward<'a>(
        &'a self,
        from: &'a str,
        to: &'a [String],
        message: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(self.run(from, to, message))
    }
}
