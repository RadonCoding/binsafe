use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMRegister, VMWidth};
use crate::vm::encoders::{Effect, Encode, Keys};
use std::any::Any;

#[derive(Debug)]
pub struct LoadRegister {
    pub width: VMWidth,
    pub source: VMRegister,
    pub keys: Keys,
}

impl Encode for LoadRegister {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::LoadRegister)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = vec![rt.mapper.index(self.width)];
        bytes.extend(
            self.keys
                .bytes((self.consumes() + self.produces()) as usize),
        );
        bytes.push(rt.mapper.index(self.source));
        bytes
    }
    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn seal(&mut self, _rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }

    fn reads(&self) -> Vec<super::Effect> {
        vec![Effect::Register(self.source)]
    }

    fn consumes(&self) -> i32 {
        0
    }

    fn produces(&self) -> i32 {
        1
    }
}
