use std::collections::BTreeMap;

use moirai_core_types::TensorData;

#[derive(Default)]
pub struct ReferenceStore {
    records: BTreeMap<String, TensorData>,
}

impl ReferenceStore {
    pub fn get(&self, key: &str) -> Option<TensorData> {
        self.records.get(key).cloned()
    }

    pub fn put(&mut self, key: String, value: TensorData) -> Option<TensorData> {
        self.records.insert(key, value)
    }

    pub fn delete(&mut self, key: &str) -> Option<TensorData> {
        self.records.remove(key)
    }

    pub fn scan_prefix(&self, prefix: &str) -> Vec<(String, TensorData)> {
        self.records
            .range(prefix.to_owned()..)
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }
}
