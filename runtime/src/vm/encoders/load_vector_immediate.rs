use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMRegister, VMWidth};
use crate::vm::encoders::{Effect, Encode, Keys};
use std::any::Any;

#[derive(Debug)]
pub(crate) struct LoadVectorImmediate {
    pub width: VMWidth,
    pub source: Vec<u8>,
    pub keys: Keys,
}

impl Encode for LoadVectorImmediate {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::LoadVectorImmediate)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = vec![rt.mapper.index(self.width)];
        bytes.extend(
            self.keys
                .bytes((self.consumes() + self.produces()) as usize),
        );
        bytes.extend_from_slice(&self.source);
        bytes
    }

    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn reads(&self) -> Vec<super::Effect> {
        vec![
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
        transform(&mut self.source, 0);
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }
}
