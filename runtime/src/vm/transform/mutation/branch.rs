use crate::utils::inverse;
use crate::vm::bytecode::{Expression, VMRegister};
use crate::vm::encoders::branch::{registers, VARIABLES};
use rand::Rng;

/// Grounds `predicate` against [`VMRegister::VImmAdd`] and [`VMRegister::VImmMul`].
pub fn ground<R: Rng + ?Sized>(
    predicate: Expression,
    addend: u64,
    multiplier: u64,
    rng: &mut R,
) -> Expression {
    if is_tautology(&predicate) {
        opaque(1, addend, multiplier, rng)
    } else if is_contradiction(&predicate) {
        opaque(0, addend, multiplier, rng)
    } else {
        pad(predicate, addend, multiplier, rng)
    }
}

/// Builds an opaque predicate equal to `target`.
fn opaque<R: Rng + ?Sized>(
    target: u64,
    addend: u64,
    multiplier: u64,
    rng: &mut R,
) -> Expression {
    let mut predicate = term(target, addend, multiplier, rng);

    let rounds = rng.gen_range(0..=1);

    for _ in 0..rounds {
        let extra = term(target, addend, multiplier, rng);

        let candidate = match rng.gen_range(0..2) {
            0 => Expression::And(Box::new(predicate.clone()), Box::new(extra)),
            _ => Expression::Or(Box::new(predicate.clone()), Box::new(extra)),
        };

        if registers(&candidate) <= VARIABLES {
            predicate = candidate;
        }
    }

    predicate
}

/// Folds value-preserving terms into `predicate`.
fn pad<R: Rng + ?Sized>(
    predicate: Expression,
    addend: u64,
    multiplier: u64,
    rng: &mut R,
) -> Expression {
    let mut predicate = predicate;

    let rounds = rng.gen_range(1..=2);

    for _ in 0..rounds {
        let candidate = match rng.gen_range(0..3) {
            0 => Expression::And(
                Box::new(predicate.clone()),
                Box::new(term(1, addend, multiplier, rng)),
            ),
            1 => Expression::Or(
                Box::new(predicate.clone()),
                Box::new(term(0, addend, multiplier, rng)),
            ),
            _ => Expression::Xor(
                Box::new(predicate.clone()),
                Box::new(term(0, addend, multiplier, rng)),
            ),
        };

        if registers(&candidate) <= VARIABLES {
            predicate = candidate;
        }
    }

    predicate
}

/// Builds a term over [`VMRegister::VImmAdd`] or [`VMRegister::VImmMul`] equal to `target`.
fn term<R: Rng + ?Sized>(
    target: u64,
    addend: u64,
    multiplier: u64,
    rng: &mut R,
) -> Expression {
    let (register, value) = match rng.gen_range(0..2) {
        0 => (VMRegister::VImmAdd, addend),
        _ => (VMRegister::VImmMul, inverse(multiplier)),
    };

    let (operation, constant): (fn(Box<Expression>, Box<Expression>) -> Expression, u64) =
        match rng.gen_range(0..3) {
            0 => (Expression::Xor, value ^ target),
            1 => (Expression::Sub, value.wrapping_sub(target)),
            _ => (Expression::Add, target.wrapping_sub(value)),
        };

    operation(
        Box::new(Expression::Register(register)),
        Box::new(Expression::Immediate(constant)),
    )
}

/// Whether `expression` is always true.
fn is_tautology(expression: &Expression) -> bool {
    matches!(expression, Expression::Not(inner) if is_contradiction(inner))
}

/// Whether `expression` is always false.
fn is_contradiction(expression: &Expression) -> bool {
    matches!(
        expression,
        Expression::Xor(left, right)
            if matches!(
                (left.as_ref(), right.as_ref()),
                (Expression::Flag(left), Expression::Flag(right)) if left == right
            )
    )
}
