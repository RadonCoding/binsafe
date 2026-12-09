use crate::runtime::Runtime;
use crate::vm::bytecode::{VMCode, VMPrecision, VMWidth};
use crate::vm::encoders::{Encode, Keys};
use std::any::Any;

#[derive(Debug)]
pub(crate) struct VectorAdd {
    pub width: VMWidth,
    pub stride: VMWidth,
    pub precision: VMPrecision,
    pub keys: Keys,
}

impl Encode for VectorAdd {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::VectorAdd)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = vec![rt.mapper.index(self.width)];
        bytes.extend(
            self.keys
                .bytes((self.consumes() + self.produces()) as usize),
        );
        bytes.push(rt.mapper.index(self.stride));
        bytes.push(rt.mapper.index(self.precision));
        bytes
    }
    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn seal(&mut self, _rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }

    fn consumes(&self) -> i32 {
        2
    }

    fn produces(&self) -> i32 {
        1
    }
}
