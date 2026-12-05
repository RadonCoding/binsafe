use crate::runtime::Runtime;
use std::any::Any;
use std::fmt::Debug;
use std::slice;

use crate::mapper::Mapper;
use crate::vm::bytecode::{Flag, VMCode, VMCondition, VMLogic, VMRegister};
use crate::vm::encoders::{Effect, Encode, Keys};

#[derive(Debug)]
pub struct Branch {
    pub logic: VMLogic,
    pub conditions: Vec<VMCondition>,
    pub keys: Keys,
}

impl Branch {
    pub fn jump(mapper: &mut Mapper) -> Self {
        Self::always(mapper, VMLogic::JAND)
    }

    pub fn call(mapper: &mut Mapper) -> Self {
        Self::always(mapper, VMLogic::CAND)
    }

    pub fn skip(mapper: &mut Mapper) -> Self {
        Self::always(mapper, VMLogic::SAND)
    }

    pub fn fallthrough(mapper: &mut Mapper) -> Self {
        Self::never(mapper, VMLogic::SAND)
    }

    fn always(mapper: &mut Mapper, logic: VMLogic) -> Self {
        Self {
            logic,
            conditions: vec![VMCondition::eq(mapper, Flag::Zero, Flag::Zero)],
            keys: Default::default(),
        }
    }

    fn never(mapper: &mut Mapper, logic: VMLogic) -> Self {
        Self {
            logic,
            conditions: vec![VMCondition::neq(mapper, Flag::Zero, Flag::Zero)],
            keys: Default::default(),
        }
    }
}

impl Encode for Branch {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn code(&self) -> Option<VMCode> {
        Some(VMCode::Branch)
    }

    fn encode(&self, rt: &mut Runtime) -> Vec<u8> {
        let mut bytes = self
            .keys
            .bytes((self.consumes() + self.produces()) as usize);
        bytes.push(rt.mapper.index(self.logic));
        bytes.push(self.conditions.len() as u8);

        for condition in &self.conditions {
            bytes.extend_from_slice(&condition.encode(rt));
        }
        bytes
    }

    fn keys(&mut self) -> Option<&mut Keys> {
        Some(&mut self.keys)
    }

    fn reads(&self) -> Vec<super::Effect> {
        vec![
            Effect::Register(VMRegister::Flags),
            Effect::Register(VMRegister::VImmAdd),
            Effect::Register(VMRegister::VImmMul),
        ]
    }

    fn writes(&self) -> Vec<super::Effect> {
        match self.logic {
            VMLogic::SAND | VMLogic::SOR => vec![],
            _ => vec![Effect::Register(VMRegister::NBranch)],
        }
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

    fn seal(&mut self, _rt: &mut Runtime, transform: &mut dyn FnMut(&mut [u8], usize)) {
        for condition in &mut self.conditions {
            transform(slice::from_mut(&mut condition.lhs), 0);
            transform(slice::from_mut(&mut condition.rhs), 0);
        }
        let count = (self.consumes() + self.produces()) as usize;
        self.keys.seal(count, transform);
    }
}
