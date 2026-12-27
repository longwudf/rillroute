use tokio::sync::{mpsc, oneshot};
pub type Inbox = mpsc::Receiver<oneshot::Sender<()>>;
pub type Probe = mpsc::Sender<oneshot::Sender<()>>;
pub fn channel() -> (Probe, Inbox) {
    mpsc::channel(4)
}
pub async fn alive(tx: &Probe) -> bool {
    let (ack, rx) = oneshot::channel();
    tx.try_send(ack).is_ok()
        && matches!(
            tokio::time::timeout(std::time::Duration::from_secs(1), rx).await,
            Ok(Ok(()))
        )
}
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn reports_dead_listener() {
        let (probe, rx) = super::channel();
        drop(rx);
        assert!(!super::alive(&probe).await);
    }
}
