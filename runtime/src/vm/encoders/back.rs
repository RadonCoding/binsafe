use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMRegister};
use crate::vm::encoders::{Effect, Encode, Keys};
use std::any::Any;

#[derive(Debug)]
pub(crate) struct Back {
    pub keys: Keys,
}

impl Encode for Back {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Back)
    }

    fn encode(&self, _rt: &mut Runtime) -> Vec<u8> {
        self.keys
            .bytes((self.consumes() + self.produces()) as usize)
    }

    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn seal(&mut self, _rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }

    fn reads(&self) -> Vec<Effect> {
        vec![Effect::Register(VMRegister::Rsp)]
    }

    fn writes(&self) -> Vec<Effect> {
        vec![
            Effect::Register(VMRegister::Rsp),
            Effect::Register(VMRegister::NBranch),
        ]
    }

    fn consumes(&self) -> i32 {
        1
    }

    fn produces(&self) -> i32 {
        0
    }

    fn is_branch(&self) -> bool {
        true
    }
}
