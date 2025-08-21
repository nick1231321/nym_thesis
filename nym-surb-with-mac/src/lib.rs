use serde::{Serialize, Deserialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SurbWithMac {
    pub mac: [u8; 32],
    pub surb: Vec<u8>, // Replace with actual type if needed
}
