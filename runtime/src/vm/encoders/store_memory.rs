use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMWidth};
use crate::vm::encoders::{Effect, Encode, Keys};
use std::any::Any;

#[derive(Debug)]
pub struct StoreMemory {
    pub width: VMWidth,
    pub keys: Keys,
}

impl Encode for StoreMemory {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::StoreMemory)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = vec![rt.mapper.index(self.width)];
        bytes.extend(
            self.keys
                .bytes((self.consumes() + self.produces()) as usize),
        );
        bytes
    }
    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn seal(&mut self, _rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }

    fn writes(&self) -> Vec<Effect> {
        vec![Effect::Memory]
    }

    fn consumes(&self) -> i32 {
        2
    }

    fn produces(&self) -> i32 {
        0
    }
}
