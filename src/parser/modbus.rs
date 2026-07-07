use crate::{
    CbModbusHdr, CbModbusData, Parser, ParserFactory, PktStrm, Prolens, packet::*,
};
use byteorder::{BigEndian, ReadBytesExt};
use std::ffi::c_void;
use std::io::Cursor;
use std::marker::PhantomData;

/// Modbus TCP 默认端口
const MODBUS_PORT: u16 = 502;

/// Modbus TCP MBAP 头长度 (7 bytes)
const MBAP_HEADER_LEN: usize = 7;

/// Modbus 功能码
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModbusFuncCode {
    ReadCoils = 0x01,
    ReadDiscreteInputs = 0x02,
    ReadHoldingRegisters = 0x03,
    ReadInputRegisters = 0x04,
    WriteSingleCoil = 0x05,
    WriteSingleRegister = 0x06,
    WriteMultipleCoils = 0x0F,
    WriteMultipleRegisters = 0x10,
    Unknown = 0xFF,
}

impl From<u8> for ModbusFuncCode {
    fn from(code: u8) -> Self {
        match code {
            0x01 => ModbusFuncCode::ReadCoils,
            0x02 => ModbusFuncCode::ReadDiscreteInputs,
            0x03 => ModbusFuncCode::ReadHoldingRegisters,
            0x04 => ModbusFuncCode::ReadInputRegisters,
            0x05 => ModbusFuncCode::WriteSingleCoil,
            0x06 => ModbusFuncCode::WriteSingleRegister,
            0x0F => ModbusFuncCode::WriteMultipleCoils,
            0x10 => ModbusFuncCode::WriteMultipleRegisters,
            _ => ModbusFuncCode::Unknown,
        }
    }
}

/// Modbus TCP MBAP 头 + PDU 头信息
#[derive(Debug, Clone)]
pub struct ModbusHeader {
    pub trans_id: u16,
    pub protocol_id: u16,
    pub length: u16,
    pub unit_id: u8,
    pub func_code: ModbusFuncCode,
}

pub struct ModbusParser<T>
where
    T: Packet,
{
    cb_hdr: Option<CbModbusHdr>,
    cb_data: Option<CbModbusData>,
    _phantom_t: PhantomData<T>,
}

impl<T> ModbusParser<T>
where
    T: Packet,
{
    pub(crate) fn new() -> Self {
        Self {
            cb_hdr: None,
            cb_data: None,
            _phantom_t: PhantomData,
        }
    }

    /// 方向确认：端口502为服务端
    fn dir_confirm(
        _c2s_strm: *mut PktStrm<T>,
        _s2c_strm: *mut PktStrm<T>,
        c2s_port: u16,
        s2c_port: u16,
    ) -> Option<bool> {
        // 如果 c2s 端口不是 502，但 s2c 端口是 502，则方向正确
        if s2c_port == MODBUS_PORT && c2s_port != MODBUS_PORT {
            Some(true)
        } else if c2s_port == MODBUS_PORT && s2c_port != MODBUS_PORT {
            Some(false)
        } else {
            // 两边都不是502或都是502，以第一个到达包的方向为准
            Some(true)
        }
    }

}

impl<T> Parser for ModbusParser<T>
where
    T: Packet + 'static,
{
    type T = T;

    fn dir_confirm(&self) -> super::DirConfirmFn<Self::T> {
        Self::dir_confirm
    }

    fn bdir_parser(
        &self,
        c2s_strm: *mut PktStrm<Self::T>,
        s2c_strm: *mut PktStrm<Self::T>,
        cb_ctx: *mut c_void,
    ) -> Option<super::ParserFuture> {
        let cb_modbus = ModbusCallbacks {
            hdr: self.cb_hdr.clone(),
            data: self.cb_data.clone(),
        };

        Some(Box::pin(async move {
            let c2s = unsafe { &mut *c2s_strm };
            let s2c = unsafe { &mut *s2c_strm };

            // Modbus 是请求-响应模式，先解析请求再解析响应
            loop {
                // 尝试从 c2s 读取一个 Modbus 帧
                let c2s_data = c2s.readn(MBAP_HEADER_LEN).await;
                match c2s_data {
                    Ok((mbap, offset)) => {
                        let mut cursor = Cursor::new(mbap);
                        let trans_id = cursor.read_u16::<BigEndian>().map_err(|_| ())?;
                        let protocol_id = cursor.read_u16::<BigEndian>().map_err(|_| ())?;
                        let length = cursor.read_u16::<BigEndian>().map_err(|_| ())?;
                        let unit_id = cursor.read_u8().map_err(|_| ())?;

                        if protocol_id != 0 || length < 1 {
                            return Err(());
                        }

                        let pdu_len = length as usize - 1;
                        if pdu_len < 1 {
                            return Err(());
                        }

                        let (func_bytes, _) = c2s.readn(1).await?;
                        let func_code = ModbusFuncCode::from(func_bytes[0]);

                        let header = ModbusHeader {
                            trans_id,
                            protocol_id,
                            length,
                            unit_id,
                            func_code,
                        };

                        if let Some(ref cb) = cb_modbus.hdr {
                            cb.borrow_mut()(&header, offset as u32, cb_ctx);
                        }

                        let data_len = pdu_len - 1;
                        if data_len > 0 {
                            let (data, data_offset) = c2s.readn(data_len).await?;
                            if let Some(ref cb) = cb_modbus.data {
                                cb.borrow_mut()(data, data_offset as u32, cb_ctx);
                            }
                        }

                        // 读取对应的响应
                        let (rsp_mbap, rsp_offset) = s2c.readn(MBAP_HEADER_LEN).await?;
                        let mut rsp_cursor = Cursor::new(rsp_mbap);
                        let rsp_trans_id = rsp_cursor.read_u16::<BigEndian>().map_err(|_| ())?;
                        let rsp_protocol_id = rsp_cursor.read_u16::<BigEndian>().map_err(|_| ())?;
                        let rsp_length = rsp_cursor.read_u16::<BigEndian>().map_err(|_| ())?;
                        let rsp_unit_id = rsp_cursor.read_u8().map_err(|_| ())?;

                        if rsp_protocol_id != 0 || rsp_length < 1 {
                            return Err(());
                        }

                        let rsp_pdu_len = rsp_length as usize - 1;
                        if rsp_pdu_len < 1 {
                            return Err(());
                        }

                        let (rsp_func_bytes, _) = s2c.readn(1).await?;
                        let rsp_func_code = ModbusFuncCode::from(rsp_func_bytes[0]);

                        // 响应中功能码最高位可能被置1表示异常
                        let rsp_header = ModbusHeader {
                            trans_id: rsp_trans_id,
                            protocol_id: rsp_protocol_id,
                            length: rsp_length,
                            unit_id: rsp_unit_id,
                            func_code: rsp_func_code,
                        };

                        if let Some(ref cb) = cb_modbus.hdr {
                            cb.borrow_mut()(&rsp_header, rsp_offset as u32, cb_ctx);
                        }

                        let rsp_data_len = rsp_pdu_len - 1;
                        if rsp_data_len > 0 {
                            let (data, data_offset) = s2c.readn(rsp_data_len).await?;
                            if let Some(ref cb) = cb_modbus.data {
                                cb.borrow_mut()(data, data_offset as u32, cb_ctx);
                            }
                        }
                    }
                    Err(_) => return Ok(()),
                }
            }
        }))
    }
}

pub(crate) struct ModbusFactory<T> {
    _phantom_t: PhantomData<T>,
}

impl<T> ParserFactory<T> for ModbusFactory<T>
where
    T: Packet + 'static,
{
    fn new() -> Self {
        Self {
            _phantom_t: PhantomData,
        }
    }

    fn create(&self, prolens: &Prolens<T>) -> Box<dyn Parser<T = T>> {
        let mut parser = Box::new(ModbusParser::new());
        parser.cb_hdr = prolens.cb_modbus_hdr.clone();
        parser.cb_data = prolens.cb_modbus_data.clone();
        parser
    }
}

#[derive(Clone)]
pub(crate) struct ModbusCallbacks {
    pub(crate) hdr: Option<CbModbusHdr>,
    pub(crate) data: Option<CbModbusData>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// 构造一个 Modbus TCP 请求帧
    fn build_modbus_request(trans_id: u16, unit_id: u8, func_code: u8, data: &[u8]) -> Vec<u8> {
        let length = (1 + 1 + data.len()) as u16; // unit_id + func_code + data
        let mut frame = Vec::new();
        // MBAP header
        frame.extend_from_slice(&trans_id.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes()); // protocol_id = 0
        frame.extend_from_slice(&length.to_be_bytes());
        frame.push(unit_id);
        // PDU
        frame.push(func_code);
        frame.extend_from_slice(data);
        frame
    }

    /// 构造一个 Modbus TCP 响应帧
    fn build_modbus_response(trans_id: u16, unit_id: u8, func_code: u8, data: &[u8]) -> Vec<u8> {
        build_modbus_request(trans_id, unit_id, func_code, data)
    }

    #[test]
    fn test_modbus_parser_request_response() {
        let headers = Rc::new(RefCell::new(Vec::<ModbusHeader>::new()));
        let data_pieces = Rc::new(RefCell::new(Vec::<Vec<u8>>::new()));

        let headers_clone = headers.clone();
        let data_clone = data_pieces.clone();

        let mut protolens = Prolens::<CapPacket>::default();
        protolens.set_cb_modbus_hdr(move |hdr: &ModbusHeader, _offset: u32, _ctx: *mut c_void| {
            headers_clone.borrow_mut().push(hdr.clone());
        });
        protolens.set_cb_modbus_data(move |data: &[u8], _offset: u32, _ctx: *mut c_void| {
            data_clone.borrow_mut().push(data.to_vec());
        });

        // 构建 Modbus 请求: Read Holding Registers (func=0x03, 起始地址=0x0000, 数量=10)
        let request_data = [0x00, 0x00, 0x00, 0x0A]; // 起始地址 + 寄存器数量
        let req_frame = build_modbus_request(0x0001, 1, 0x03, &request_data);

        // 构建 Modbus 响应: 字节数=20, 寄存器值数据
        let mut response_data = vec![20]; // 字节计数
        response_data.extend_from_slice(&[0u8; 20]); // 10个寄存器的值
        let rsp_frame = build_modbus_response(0x0001, 1, 0x03, &response_data);

        // 构建数据包
        let sport = 12345;
        let dport = 502;

        let req_pkt = build_pkt_payload2(1000, &req_frame, sport, dport, false);
        let _ = req_pkt.decode();

        let rsp_pkt = build_pkt_payload2(2000, &rsp_frame, dport, sport, false);
        let _ = rsp_pkt.decode();

        let mut task = protolens.new_task(TransProto::Tcp);
        protolens.set_task_parser(&mut task, L7Proto::Modbus);

        protolens.run_task(&mut task, req_pkt);
        protolens.run_task(&mut task, rsp_pkt);

        let headers_guard = headers.borrow();
        assert!(headers_guard.len() >= 2, "应该至少解析出请求和响应两个头部");

        // 验证请求头
        assert_eq!(headers_guard[0].trans_id, 0x0001);
        assert_eq!(headers_guard[0].protocol_id, 0);
        assert_eq!(headers_guard[0].unit_id, 1);
        assert_eq!(headers_guard[0].func_code, ModbusFuncCode::ReadHoldingRegisters);

        // 验证响应头
        assert_eq!(headers_guard[1].trans_id, 0x0001);
        assert_eq!(headers_guard[1].protocol_id, 0);
        assert_eq!(headers_guard[1].unit_id, 1);

        // 验证数据
        let data_guard = data_pieces.borrow();
        assert!(data_guard.len() >= 2, "应该至少解析出请求和响应两段数据");
    }

    #[test]
    fn test_modbus_func_code_conversion() {
        assert_eq!(ModbusFuncCode::from(0x01), ModbusFuncCode::ReadCoils);
        assert_eq!(ModbusFuncCode::from(0x03), ModbusFuncCode::ReadHoldingRegisters);
        assert_eq!(ModbusFuncCode::from(0x05), ModbusFuncCode::WriteSingleCoil);
        assert_eq!(ModbusFuncCode::from(0x06), ModbusFuncCode::WriteSingleRegister);
        assert_eq!(ModbusFuncCode::from(0x0F), ModbusFuncCode::WriteMultipleCoils);
        assert_eq!(ModbusFuncCode::from(0x10), ModbusFuncCode::WriteMultipleRegisters);
        assert_eq!(ModbusFuncCode::from(0x99), ModbusFuncCode::Unknown);
    }

    #[test]
    fn test_modbus_write_single_coil() {
        let headers = Rc::new(RefCell::new(Vec::<ModbusHeader>::new()));
        let headers_clone = headers.clone();

        let mut protolens = Prolens::<CapPacket>::default();
        protolens.set_cb_modbus_hdr(move |hdr: &ModbusHeader, _offset: u32, _ctx: *mut c_void| {
            headers_clone.borrow_mut().push(hdr.clone());
        });

        // Write Single Coil: 地址=0x0001, 值=0xFF00(ON)
        let request_data = [0x00, 0x01, 0xFF, 0x00];
        let req_frame = build_modbus_request(0x0002, 1, 0x05, &request_data);

        let sport = 12345;
        let dport = 502;

        let req_pkt = build_pkt_payload2(1000, &req_frame, sport, dport, false);
        let _ = req_pkt.decode();

        let mut task = protolens.new_task(TransProto::Tcp);
        protolens.set_task_parser(&mut task, L7Proto::Modbus);

        protolens.run_task(&mut task, req_pkt);

        let headers_guard = headers.borrow();
        assert!(headers_guard.len() >= 1);
        assert_eq!(headers_guard[0].func_code, ModbusFuncCode::WriteSingleCoil);
    }

    #[test]
    fn test_modbus_multiple_frames() {
        let headers = Rc::new(RefCell::new(Vec::<ModbusHeader>::new()));
        let headers_clone = headers.clone();

        let mut protolens = Prolens::<CapPacket>::default();
        protolens.set_cb_modbus_hdr(move |hdr: &ModbusHeader, _offset: u32, _ctx: *mut c_void| {
            headers_clone.borrow_mut().push(hdr.clone());
        });

        let sport = 12345;
        let dport = 502;

        // 第一个请求-响应对: Read Coils
        let frame1_data = [0x00, 0x01, 0x00, 0x08];
        let req1 = build_modbus_request(0x0001, 1, 0x01, &frame1_data);
        let req1_pkt = build_pkt_payload2(1000, &req1, sport, dport, false);
        let _ = req1_pkt.decode();

        let mut rsp1_data = vec![1]; // 字节计数
        rsp1_data.push(0x05); // 8个线圈的状态(1字节)
        let rsp1 = build_modbus_response(0x0001, 1, 0x01, &rsp1_data);
        let rsp1_pkt = build_pkt_payload2(2000, &rsp1, dport, sport, false);
        let _ = rsp1_pkt.decode();

        // 第二个请求-响应对: Read Input Registers
        let frame2_data = [0x00, 0x0A, 0x00, 0x02];
        let req2 = build_modbus_request(0x0002, 1, 0x04, &frame2_data);
        let req2_pkt = build_pkt_payload2(3000, &req2, sport, dport, false);
        let _ = req2_pkt.decode();

        let mut rsp2_data = vec![4]; // 字节计数(2个寄存器=4字节)
        rsp2_data.extend_from_slice(&[0x00, 0x01, 0x00, 0x02]);
        let rsp2 = build_modbus_response(0x0002, 1, 0x04, &rsp2_data);
        let rsp2_pkt = build_pkt_payload2(4000, &rsp2, dport, sport, false);
        let _ = rsp2_pkt.decode();

        let mut task = protolens.new_task(TransProto::Tcp);
        protolens.set_task_parser(&mut task, L7Proto::Modbus);

        protolens.run_task(&mut task, req1_pkt);
        protolens.run_task(&mut task, rsp1_pkt);
        protolens.run_task(&mut task, req2_pkt);
        protolens.run_task(&mut task, rsp2_pkt);

        let headers_guard = headers.borrow();
        assert!(headers_guard.len() >= 2, "应该至少解析出两个Modbus帧, 实际: {}", headers_guard.len());
        assert_eq!(headers_guard[0].func_code, ModbusFuncCode::ReadCoils);
    }
}
