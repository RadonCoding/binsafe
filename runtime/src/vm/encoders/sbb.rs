use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMRegister, VMWidth};
use crate::vm::encoders::{Effect, Encode};
use std::any::Any;

#[derive(Debug)]
pub struct Sbb {
    pub width: VMWidth,
}

impl Encode for Sbb {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Sbb)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        vec![rt.mapper.index(self.width)]
    }

    fn reads(&self) -> Vec<super::Effect> {
        vec![Effect::Register(VMRegister::Flags)]
    }

    fn writes(&self) -> Vec<super::Effect> {
        vec![Effect::Register(VMRegister::Flags)]
    }

    fn consumes(&self) -> i32 {
        2
    }

    fn produces(&self) -> i32 {
        1
    }
}
