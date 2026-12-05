use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMVector, VMWidth};
use crate::vm::encoders::{Effect, Encode};
use std::any::Any;

#[derive(Debug)]
pub struct StoreExtend {
    pub width: VMWidth,
    pub destination: VMVector,
}

impl Encode for StoreExtend {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::StoreExtend)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        vec![
            rt.mapper.index(self.width),
            rt.mapper.index(self.destination),
        ]
    }

    fn writes(&self) -> Vec<super::Effect> {
        vec![Effect::Vector(self.destination)]
    }

    fn consumes(&self) -> i32 {
        2
    }

    fn produces(&self) -> i32 {
        0
    }
}
