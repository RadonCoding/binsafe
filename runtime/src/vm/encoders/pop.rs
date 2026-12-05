use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMRegister};
use crate::vm::encoders::{Effect, Encode};
use std::any::Any;
use std::fmt::{Debug, Formatter, Result};

pub struct Pop {
    _marker: u8,
}

impl Pop {
    pub fn new() -> Self {
        Self { _marker: 0 }
    }
}

impl Debug for Pop {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_struct(self.name()).finish()
    }
}

impl Encode for Pop {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Pop)
    }

    fn encode(&self, _rt: &mut Runtime) -> Vec<u8> {
        vec![]
    }

    fn reads(&self) -> Vec<Effect> {
        vec![Effect::Memory, Effect::Register(VMRegister::Rsp)]
    }

    fn writes(&self) -> Vec<Effect> {
        vec![Effect::Register(VMRegister::Rsp)]
    }

    fn consumes(&self) -> i32 {
        0
    }

    fn produces(&self) -> i32 {
        1
    }
}
