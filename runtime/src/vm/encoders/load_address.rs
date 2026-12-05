use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMMemory, VMRegister};
use crate::vm::encoders::{Effect, Encode, Keys};
use std::any::Any;

#[derive(Debug)]
pub struct LoadAddress {
    pub source: VMMemory,
    pub keys: Keys,
}

impl Encode for LoadAddress {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::LoadAddress)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = self
            .keys
            .bytes((self.consumes() + self.produces()) as usize);
        bytes.extend(self.source.encode(rt));
        bytes
    }

    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn reads(&self) -> Vec<Effect> {
        vec![
            Effect::Register(self.source.base),
            Effect::Register(self.source.index),
            Effect::Register(VMRegister::VImmAdd),
            Effect::Register(VMRegister::VImmMul),
        ]
    }

    fn consumes(&self) -> i32 {
        0
    }

    fn produces(&self) -> i32 {
        1
    }

    fn seal(&mut self, _rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let mut displacement = self.source.displacement.to_le_bytes();
        transform(&mut displacement, 0);
        self.source.displacement = i32::from_le_bytes(displacement);
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }
}
