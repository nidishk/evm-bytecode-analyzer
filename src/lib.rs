//! EVM Bytecode Analyzer
//!
//! Parses and analyzes EVM bytecode for opcodes, gas, and patterns

/// EVM Opcodes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Opcode {
    Stop = 0x00,
    Add = 0x01,
    Mul = 0x02,
    Sub = 0x03,
    Div = 0x04,
    Mod = 0x06,
    Exp = 0x0a,
    Lt = 0x10,
    Gt = 0x11,
    Eq = 0x14,
    IsZero = 0x15,
    And = 0x16,
    Or = 0x17,
    Xor = 0x18,
    Not = 0x19,
    Sha3 = 0x20,
    Address = 0x30,
    Balance = 0x31,
    Caller = 0x33,
    CallValue = 0x34,
    CallDataLoad = 0x35,
    CallDataSize = 0x36,
    MLoad = 0x51,
    MStore = 0x52,
    SLoad = 0x54,
    SStore = 0x55,
    Jump = 0x56,
    JumpI = 0x57,
    Pc = 0x58,
    Gas = 0x5a,
    JumpDest = 0x5b,
    Push1 = 0x60,
    Push32 = 0x7f,
    Dup1 = 0x80,
    Swap1 = 0x90,
    Log0 = 0xa0,
    Create = 0xf0,
    Call = 0xf1,
    Return = 0xf3,
    DelegateCall = 0xf4,
    StaticCall = 0xfa,
    Revert = 0xfd,
    SelfDestruct = 0xff,
    Invalid = 0xfe,
}

impl Opcode {
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Opcode::Stop,
            0x01 => Opcode::Add,
            0x02 => Opcode::Mul,
            0x03 => Opcode::Sub,
            0x04 => Opcode::Div,
            0x06 => Opcode::Mod,
            0x0a => Opcode::Exp,
            0x10 => Opcode::Lt,
            0x11 => Opcode::Gt,
            0x14 => Opcode::Eq,
            0x15 => Opcode::IsZero,
            0x16 => Opcode::And,
            0x17 => Opcode::Or,
            0x18 => Opcode::Xor,
            0x19 => Opcode::Not,
            0x20 => Opcode::Sha3,
            0x30 => Opcode::Address,
            0x31 => Opcode::Balance,
            0x33 => Opcode::Caller,
            0x34 => Opcode::CallValue,
            0x35 => Opcode::CallDataLoad,
            0x36 => Opcode::CallDataSize,
            0x51 => Opcode::MLoad,
            0x52 => Opcode::MStore,
            0x54 => Opcode::SLoad,
            0x55 => Opcode::SStore,
            0x56 => Opcode::Jump,
            0x57 => Opcode::JumpI,
            0x58 => Opcode::Pc,
            0x5a => Opcode::Gas,
            0x5b => Opcode::JumpDest,
            0xf0 => Opcode::Create,
            0xf1 => Opcode::Call,
            0xf3 => Opcode::Return,
            0xf4 => Opcode::DelegateCall,
            0xfa => Opcode::StaticCall,
            0xfd => Opcode::Revert,
            0xff => Opcode::SelfDestruct,
            b if (0x60..=0x7f).contains(&b) => Opcode::Push1,
            b if (0x80..=0x8f).contains(&b) => Opcode::Dup1,
            b if (0x90..=0x9f).contains(&b) => Opcode::Swap1,
            b if (0xa0..=0xa4).contains(&b) => Opcode::Log0,
            _ => Opcode::Invalid,
        }
    }

    pub fn gas_cost(&self) -> u64 {
        match self {
            Opcode::Stop => 0,
            Opcode::Add | Opcode::Sub | Opcode::Lt | Opcode::Gt | Opcode::Eq => 3,
            Opcode::Mul | Opcode::Div | Opcode::Mod => 5,
            Opcode::Exp => 10,
            Opcode::Sha3 => 30,
            Opcode::SLoad => 200,
            Opcode::SStore => 5000,
            Opcode::Call | Opcode::DelegateCall | Opcode::StaticCall => 100,
            Opcode::Create => 32000,
            _ => 3,
        }
    }

    pub fn is_push(&self) -> bool {
        matches!(self, Opcode::Push1 | Opcode::Push32)
    }

    pub fn is_jump(&self) -> bool {
        matches!(self, Opcode::Jump | Opcode::JumpI)
    }
}

#[derive(Debug, Clone)]
pub struct Instruction {
    pub offset: usize,
    pub opcode: Opcode,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub struct Analysis {
    pub instructions: Vec<Instruction>,
    pub jump_dests: Vec<usize>,
    pub estimated_gas: u64,
    pub has_selfdestruct: bool,
    pub has_delegatecall: bool,
    pub external_calls: usize,
}

pub fn analyze(bytecode: &[u8]) -> Analysis {
    let mut instructions = Vec::new();
    let mut jump_dests = Vec::new();
    let mut estimated_gas = 0u64;
    let mut has_selfdestruct = false;
    let mut has_delegatecall = false;
    let mut external_calls = 0;
    
    let mut i = 0;
    while i < bytecode.len() {
        let byte = bytecode[i];
        let opcode = Opcode::from_byte(byte);
        
        let data_size = if (0x60..=0x7f).contains(&byte) {
            (byte - 0x5f) as usize
        } else {
            0
        };
        
        let data = if data_size > 0 && i + data_size < bytecode.len() {
            bytecode[i + 1..=i + data_size].to_vec()
        } else {
            Vec::new()
        };
        
        instructions.push(Instruction {
            offset: i,
            opcode,
            data: data.clone(),
        });
        
        if opcode == Opcode::JumpDest {
            jump_dests.push(i);
        }
        
        estimated_gas += opcode.gas_cost();
        
        match opcode {
            Opcode::SelfDestruct => has_selfdestruct = true,
            Opcode::DelegateCall => has_delegatecall = true,
            Opcode::Call | Opcode::StaticCall => external_calls += 1,
            _ => {}
        }
        
        i += 1 + data_size;
    }
    
    Analysis {
        instructions,
        jump_dests,
        estimated_gas,
        has_selfdestruct,
        has_delegatecall,
        external_calls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opcode_from_byte() {
        assert_eq!(Opcode::from_byte(0x00), Opcode::Stop);
        assert_eq!(Opcode::from_byte(0x01), Opcode::Add);
        assert_eq!(Opcode::from_byte(0x60), Opcode::Push1);
        assert_eq!(Opcode::from_byte(0xf1), Opcode::Call);
    }

    #[test]
    fn test_gas_costs() {
        assert_eq!(Opcode::Add.gas_cost(), 3);
        assert_eq!(Opcode::SStore.gas_cost(), 5000);
        assert_eq!(Opcode::Create.gas_cost(), 32000);
    }

    #[test]
    fn test_simple_bytecode() {
        let bytecode = vec![0x60, 0x40, 0x60, 0x80, 0x01, 0x00];
        let analysis = analyze(&bytecode);
        
        assert!(!analysis.instructions.is_empty());
        assert!(!analysis.has_selfdestruct);
    }

    #[test]
    fn test_detect_delegatecall() {
        let bytecode = vec![0xf4];
        let analysis = analyze(&bytecode);
        
        assert!(analysis.has_delegatecall);
    }

    #[test]
    fn test_detect_selfdestruct() {
        let bytecode = vec![0xff];
        let analysis = analyze(&bytecode);
        
        assert!(analysis.has_selfdestruct);
    }

    #[test]
    fn test_jump_dests() {
        let bytecode = vec![0x5b, 0x00, 0x5b, 0x00];
        let analysis = analyze(&bytecode);
        
        assert_eq!(analysis.jump_dests.len(), 2);
        assert_eq!(analysis.jump_dests, vec![0, 2]);
    }
}
