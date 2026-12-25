use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type PeerId = [u8; 32];
pub type NodeId = [u8; 32];

const REVOCATION_DOMAIN: &[u8] = b"01101983:epoch-key-revocation:v1:";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofNode {
    pub id: NodeId,
    pub signer: PeerId,
    pub epoch: u64,
    pub parents: Vec<NodeId>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovernancePolicy {
    pub governance_epoch: u64,
    pub threshold: usize,
    pub authorized_signers: BTreeSet<PeerId>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationApproval {
    pub signer: PeerId,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofLedger {
    nodes: BTreeMap<NodeId, ProofNode>,
    insertion_order: Vec<NodeId>,
    revoked_epoch_keys: BTreeSet<(u64, PeerId)>,
    active_nodes: BTreeSet<NodeId>,
    quarantined_nodes: BTreeSet<NodeId>,
}

impl ProofLedger {
    /// Call only after the incoming claim's transport identity, signature, and logical proof pass.
    /// Parent-before-child admission makes the stored graph acyclic by construction.
    pub fn ingest_verified_node(&mut self, node: ProofNode) -> Result<(), &'static str> {
        if self.nodes.contains_key(&node.id) {
            return Err("duplicate proof node identifier");
        }
        if self.revoked_epoch_keys.contains(&(node.epoch, node.signer)) {
            return Err("proof signer key is revoked for this epoch");
        }
        let mut unique_parents = BTreeSet::new();
        for parent in &node.parents {
            if !unique_parents.insert(*parent) {
                return Err("duplicate parent reference");
            }
            if !self.nodes.contains_key(parent) {
                return Err("proof parent is missing");
            }
            if !self.active_nodes.contains(parent) {
                return Err("proof parent is not active");
            }
        }
        self.insertion_order.push(node.id);
        self.active_nodes.insert(node.id);
        self.nodes.insert(node.id, node);
        Ok(())
    }

    /// Retroactively revokes a particular key at a particular historical epoch.
    /// Descendants are deactivated transitively, even when they were signed in later epochs.
    pub fn apply_governed_revocation(
        &mut self,
        target_epoch: u64,
        target_peer: PeerId,
        policy: &GovernancePolicy,
        approvals: &[RevocationApproval],
    ) -> Result<Vec<NodeId>, &'static str> {
        if policy.threshold == 0 || policy.threshold > policy.authorized_signers.len() {
            return Err("invalid governance threshold");
        }
        if target_epoch > policy.governance_epoch {
            return Err("cannot revoke a key from a future governance epoch");
        }
        let payload = revocation_payload(policy.governance_epoch, target_epoch, &target_peer);
        let mut valid_approvers = BTreeSet::new();
        for approval in approvals {
            if !policy.authorized_signers.contains(&approval.signer)
                || !valid_approvers.insert(approval.signer)
            {
                continue;
            }
            let Ok(key) = VerifyingKey::from_bytes(&approval.signer) else { continue; };
            let Ok(signature_bytes) = hex::decode(&approval.signature_hex) else { continue; };
            let Ok(signature) = Signature::from_slice(&signature_bytes) else { continue; };
            if key.verify_strict(&payload, &signature).is_err() {
                valid_approvers.remove(&approval.signer);
            }
        }
        if valid_approvers.len() < policy.threshold {
            return Err("insufficient unique governance approvals for key revocation");
        }

        self.revoked_epoch_keys.insert((target_epoch, target_peer));
        Ok(self.recompute_active_set())
    }

    pub fn is_active(&self, node_id: &NodeId) -> bool {
        self.active_nodes.contains(node_id)
    }

    pub fn is_quarantined(&self, node_id: &NodeId) -> bool {
        self.quarantined_nodes.contains(node_id)
    }

    pub fn active_ids(&self) -> &BTreeSet<NodeId> {
        &self.active_nodes
    }

    pub fn revoked_epoch_keys(&self) -> &BTreeSet<(u64, PeerId)> {
        &self.revoked_epoch_keys
    }

    fn recompute_active_set(&mut self) -> Vec<NodeId> {
        let previous_active = self.active_nodes.clone();
        let mut next_active = BTreeSet::new();

        for id in &self.insertion_order {
            let Some(node) = self.nodes.get(id) else { continue; };
            let key_revoked = self.revoked_epoch_keys.contains(&(node.epoch, node.signer));
            let parents_active = node.parents.iter().all(|parent| next_active.contains(parent));
            if !key_revoked && parents_active {
                next_active.insert(*id);
            }
        }

        let invalidated = previous_active.difference(&next_active).copied().collect::<Vec<_>>();
        self.quarantined_nodes = self.nodes.keys()
            .filter(|id| !next_active.contains(*id))
            .copied()
            .collect();
        self.active_nodes = next_active;
        invalidated
    }
}

pub fn revocation_payload(governance_epoch: u64, target_epoch: u64, target_peer: &PeerId) -> Vec<u8> {
    let mut payload = Vec::with_capacity(REVOCATION_DOMAIN.len() + 8 + 8 + 32);
    payload.extend_from_slice(REVOCATION_DOMAIN);
    payload.extend_from_slice(&governance_epoch.to_le_bytes());
    payload.extend_from_slice(&target_epoch.to_le_bytes());
    payload.extend_from_slice(target_peer);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn node(id: u8, signer: &SigningKey, epoch: u64, parents: Vec<NodeId>) -> ProofNode {
        let mut node_id = [0u8; 32];
        node_id[0] = id;
        ProofNode { id: node_id, signer: signer.verifying_key().to_bytes(), epoch, parents }
    }

    fn approval(key: &SigningKey, governance_epoch: u64, target_epoch: u64, target: &PeerId) -> RevocationApproval {
        RevocationApproval {
            signer: key.verifying_key().to_bytes(),
            signature_hex: hex::encode(key.sign(&revocation_payload(governance_epoch, target_epoch, target)).to_bytes()),
        }
    }

    #[test]
    fn historical_key_revocation_rolls_back_transitive_descendants() {
        let historical = SigningKey::generate(&mut OsRng);
        let later = SigningKey::generate(&mut OsRng);
        let unrelated = SigningKey::generate(&mut OsRng);
        let governance_a = SigningKey::generate(&mut OsRng);
        let governance_b = SigningKey::generate(&mut OsRng);

        let root = node(1, &historical, 4, vec![]);
        let root_id = root.id;
        let child = node(2, &later, 5, vec![root_id]);
        let child_id = child.id;
        let grandchild = node(3, &later, 6, vec![child_id]);
        let grandchild_id = grandchild.id;
        let independent = node(4, &unrelated, 6, vec![]);
        let independent_id = independent.id;

        let mut ledger = ProofLedger::default();
        ledger.ingest_verified_node(root).unwrap();
        ledger.ingest_verified_node(child).unwrap();
        ledger.ingest_verified_node(grandchild).unwrap();
        ledger.ingest_verified_node(independent).unwrap();

        let policy = GovernancePolicy {
            governance_epoch: 9,
            threshold: 2,
            authorized_signers: [governance_a.verifying_key().to_bytes(), governance_b.verifying_key().to_bytes()].into(),
        };
        let approvals = vec![
            approval(&governance_a, 9, 4, &historical.verifying_key().to_bytes()),
            approval(&governance_b, 9, 4, &historical.verifying_key().to_bytes()),
        ];
        let invalidated = ledger.apply_governed_revocation(
            4, historical.verifying_key().to_bytes(), &policy, &approvals,
        ).unwrap();

        assert_eq!(invalidated.len(), 3);
        assert!(!ledger.is_active(&root_id));
        assert!(!ledger.is_active(&child_id));
        assert!(!ledger.is_active(&grandchild_id));
        assert!(ledger.is_active(&independent_id));
        assert!(ledger.is_quarantined(&grandchild_id));
    }

    #[test]
    fn insufficient_or_duplicate_governance_votes_do_not_revoke() {
        let target = SigningKey::generate(&mut OsRng);
        let voter = SigningKey::generate(&mut OsRng);
        let node = node(1, &target, 2, vec![]);
        let id = node.id;
        let mut ledger = ProofLedger::default();
        ledger.ingest_verified_node(node).unwrap();

        let voter_id = voter.verifying_key().to_bytes();
        let policy = GovernancePolicy {
            governance_epoch: 3,
            threshold: 2,
            authorized_signers: [voter_id].into(),
        };
        let duplicate = approval(&voter, 3, 2, &target.verifying_key().to_bytes());
        assert!(ledger.apply_governed_revocation(2, target.verifying_key().to_bytes(), &policy, &[duplicate.clone(), duplicate]).is_err());
        assert!(ledger.is_active(&id));
    }

    #[test]
    fn revoked_historical_key_cannot_admit_new_nodes() {
        let target = SigningKey::generate(&mut OsRng);
        let voter_a = SigningKey::generate(&mut OsRng);
        let voter_b = SigningKey::generate(&mut OsRng);
        let mut ledger = ProofLedger::default();
        let policy = GovernancePolicy {
            governance_epoch: 8,
            threshold: 2,
            authorized_signers: [voter_a.verifying_key().to_bytes(), voter_b.verifying_key().to_bytes()].into(),
        };
        let approvals = vec![
            approval(&voter_a, 8, 3, &target.verifying_key().to_bytes()),
            approval(&voter_b, 8, 3, &target.verifying_key().to_bytes()),
        ];
        ledger.apply_governed_revocation(3, target.verifying_key().to_bytes(), &policy, &approvals).unwrap();
        assert_eq!(
            ledger.ingest_verified_node(node(5, &target, 3, vec![])),
            Err("proof signer key is revoked for this epoch")
        );
    }

    #[test]
    fn missing_or_inactive_parent_is_rejected() {
        let signer = SigningKey::generate(&mut OsRng);
        let mut ledger = ProofLedger::default();
        let missing = [7u8; 32];
        assert_eq!(ledger.ingest_verified_node(node(2, &signer, 1, vec![missing])), Err("proof parent is missing"));
    }
}
