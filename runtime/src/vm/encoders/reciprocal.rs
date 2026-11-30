use crate::runtime::Runtime;
use crate::vm::bytecode::VMCode;
use crate::vm::encoders::Encode;
use std::any::Any;
use std::fmt::{Debug, Formatter, Result};

pub struct Reciprocal {
    _marker: u8,
}

impl Reciprocal {
    pub fn new() -> Self {
        Self { _marker: 0 }
    }
}

impl Debug for Reciprocal {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_struct(self.name()).finish()
    }
}

impl Encode for Reciprocal {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Reciprocal)
    }

    fn encode(&self, _rt: &mut Runtime) -> Vec<u8> {
        vec![]
    }

    fn consumes(&self) -> i32 {
        1
    }

    fn produces(&self) -> i32 {
        1
    }
}
