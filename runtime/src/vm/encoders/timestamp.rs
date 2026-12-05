use crate::runtime::Runtime;
use crate::vm::bytecode::VMCode;
use crate::vm::encoders::{Encode, Keys};
use std::any::Any;
use std::fmt::{Debug, Formatter, Result};

pub struct Timestamp {
    keys: Keys,
}

impl Timestamp {
    pub fn new() -> Self {
        Self {
            keys: Default::default(),
        }
    }
}

impl Debug for Timestamp {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_struct(self.name()).finish()
    }
}

impl Encode for Timestamp {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Timestamp)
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

    fn consumes(&self) -> i32 {
        0
    }

    fn produces(&self) -> i32 {
        2
    }
}
