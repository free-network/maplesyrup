//! Radica contracts on the Freenet node: get, put, update and watch, over one WebSocket for requests and one per
//! watched contract (as River's `watch`).
use super::log::{delta, Contract, Entry};
use anyhow::{anyhow, bail, Result};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi};
use freenet_stdlib::prelude::{ContractCode, ContractContainer, ContractInstanceId, ContractWasmAPIVersion, Parameters, UpdateData, WrappedContract, WrappedState};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};

const GET_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(45);

pub struct Node {
    url: String,
    api: Mutex<Option<WebApi>>,
}

impl Node {
    pub fn new(url: &str) -> Self {
        Self { url: url.to_string(), api: Mutex::new(None) }
    }

    /// Send `req` and wait for the answer `pick` recognises; the socket is dropped (and reopened next time) on error.
    async fn ask<T>(&self, req: ContractRequest<'static>, timeout: Duration, pick: impl Fn(HostResponse) -> Option<Result<T>>) -> Result<T> {
        let mut slot = self.api.lock().await;
        if slot.is_none() {
            let (ws, _) = tokio_tungstenite::connect_async(&self.url).await.map_err(|e| anyhow!("connecting to Freenet node at {}: {e}", self.url))?;
            *slot = Some(WebApi::start(ws));
        }
        let api = slot.as_mut().unwrap();
        let res = async {
            api.send(ClientRequest::ContractOp(req)).await?;
            tokio::time::timeout(timeout, async {
                loop {
                    if let Some(r) = pick(api.recv().await?) {
                        return r;
                    }
                }
            })
            .await
            .map_err(|_| anyhow!("Freenet node did not answer within {timeout:?}"))?
        }
        .await;
        if res.is_err() {
            *slot = None;
        }
        res
    }

    /// The contract's state, or `None` when the node cannot find it (a log nobody wrote to yet may also time out).
    pub async fn get(&self, c: &Contract) -> Result<Option<Vec<u8>>> {
        let id = *c.key().id();
        let req = ContractRequest::Get { key: id, return_contract_code: false, subscribe: false, blocking_subscribe: false };
        let res = self
            .ask(req, GET_TIMEOUT, |r| match r {
                HostResponse::ContractResponse(ContractResponse::GetResponse { key, state, .. }) if *key.id() == id => Some(Ok(Some(state.to_vec()))),
                HostResponse::ContractResponse(ContractResponse::NotFound { instance_id }) if instance_id == id => Some(Ok(None)),
                _ => None,
            })
            .await;
        match res {
            Err(e) if ["not found", "missing contract", "did not answer"].iter().any(|m| e.to_string().contains(m)) => Ok(None),
            r => r,
        }
    }

    /// Publish the contract with `state` (merged into what the network has, if it exists).
    pub async fn put(&self, c: &Contract, state: Vec<u8>) -> Result<()> {
        let key = c.key();
        let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(Arc::new(ContractCode::from(c.code)), Parameters::from(c.params.clone()))));
        if contract.key() != key {
            bail!("Radica contract key mismatch: freenet-stdlib derives {} where Radica derives {}", contract.key(), key);
        }
        let req = ContractRequest::Put { contract, state: WrappedState::new(state), related_contracts: Default::default(), subscribe: false, blocking_subscribe: false };
        self.ask(req, WRITE_TIMEOUT, |r| match r {
            HostResponse::ContractResponse(ContractResponse::PutResponse { key: k }) | HostResponse::ContractResponse(ContractResponse::UpdateResponse { key: k, .. }) if k == key => Some(Ok(())),
            _ => None,
        })
        .await
    }

    pub async fn update(&self, c: &Contract, delta: Vec<u8>) -> Result<()> {
        let key = c.key();
        let req = ContractRequest::Update { key, data: UpdateData::Delta(delta.into()) };
        self.ask(req, WRITE_TIMEOUT, |r| match r {
            HostResponse::ContractResponse(ContractResponse::UpdateResponse { key: k, .. }) if k == key => Some(Ok(())),
            _ => None,
        })
        .await
    }

    /// Add an entry to a log, creating the log if nobody wrote to it yet.
    pub async fn append(&self, c: &Contract, e: &Entry) -> Result<()> {
        match self.get(c).await? {
            None => self.put(c, delta(e)).await,
            Some(_) => self.update(c, delta(e)).await,
        }
    }

    /// Send `tag` on `tx` whenever the contract changes, and once after every (re)connect. Runs until `tx` closes.
    pub fn watch(&self, c: &Contract, tag: String, tx: mpsc::UnboundedSender<String>) -> tokio::task::JoinHandle<()> {
        let (url, id) = (self.url.clone(), *c.key().id());
        tokio::spawn(async move {
            loop {
                if let Err(e) = watch_once(&url, id, &tag, &tx).await {
                    tracing::debug!("Radica subscription to {tag} dropped: {e:#}; reconnecting");
                }
                if tx.send(tag.clone()).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
    }
}

async fn watch_once(url: &str, id: ContractInstanceId, tag: &str, tx: &mpsc::UnboundedSender<String>) -> Result<()> {
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let mut api = WebApi::start(ws);
    api.send(ClientRequest::ContractOp(ContractRequest::Subscribe { key: id, summary: None })).await?;
    loop {
        match api.recv().await? {
            HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. }) => {
                if tx.send(tag.to_string()).is_err() {
                    return Ok(());
                }
            }
            HostResponse::ContractResponse(ContractResponse::SubscribeResponse { subscribed: false, .. }) => bail!("node refused the subscription"),
            _ => {}
        }
    }
}
