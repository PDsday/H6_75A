#include "PDC650_lib.h"
#include "AppFunc.h"
#include "GlobalVar_POUS.h"
#include "Calculation.h"
#include "MainState.h"


 REAL    Act_PitchPositionBak;
	BOOL		PDC650_faultReset 			= FALSE;


void MainDriveState_Control(void)
{

/***********************局部变量定义*********************/
/* 驱动器状态机标识判断码 */
	WORD				MaskedStatusword;	

	
//***************驱动器状态机切换控制**************
/*驱动器有限状态机状态获取 */
	MaskedStatusword    = 	(( DoubleRAM.inverter_statusword ) &  VALID_STATUS_MASK );
	if (((MaskedStatusword == 0 ) || (MaskedStatusword == 32)))	//初始化 32：bit5=1 快速停机无效
	{	
		DriveP6FSM  = STATUS_NOT_READY_TO_SWITCH_ON;	
	}
	else if (((MaskedStatusword == 64) || (MaskedStatusword == 96)))//伺服无故障 64：bit6=1伺服准备好		96：bit6=1伺服准备好	bit5=1快速停机无效
	{	
		DriveP6FSM  = STATUS_SWITCH_ON_DISABLED;	
	}
	else if (MaskedStatusword == 33)		//伺服准备好 33：bit5=1快速停机无效；bit0=1伺服无故障
	{	
		DriveP6FSM = STATUS_READY_TO_SWITCH_ON;		
	}
	else if (MaskedStatusword == 35)		//等待打开伺服使能 35：bit5=1快速停机无效；bit1=1等待打开伺服使能；bit0=1伺服无故障
	{	
		DriveP6FSM  = STATUS_SWITCHED_ON;	
	}
	else if (MaskedStatusword == 39)		//伺服运行 39：bit5=1快速停机无效；bit2=1伺服运行；bit1=1等待打开伺服使能；bit0=1伺服无故障
	{	
		DriveP6FSM  = STATUS_OPERATION_ENABLED;		
	}
	else if (MaskedStatusword == 7)			//快速停机 07：bit5=0快速停机有效；bit2=1伺服运行；bit1=1等待打开伺服使能；bit0=1伺服无故障
	{	
		DriveP6FSM  = STATUS_QUICK_STOP_ACTIVE;		
	}
	else if (((MaskedStatusword == 15) || (MaskedStatusword == 47)))//故障停机 15：bit5=0快速停机有效；bit3=1故障；bit2=1伺服运行；bit1=1等待打开伺服使能；bit0=1伺服无故障
	{																//故障停机 47：bit5=1快速停机无效；bit3=1故障；bit2=1伺服运行；bit1=1等待打开伺服使能；bit0=1伺服无故障
		DriveP6FSM  = STATUS_FAULT_REACTION_ACTIVE;					
	}
	else if ((MaskedStatusword == 8) || (MaskedStatusword == 40)) 	//故障  8：bit5=0快速停机有效；bit3=1故障
	{																//故障 40：bit5=1快速停机无效；bit3=1故障
		DriveP6FSM  = STATUS_FAULT;		//故障										
	}


/* 对应MPC有限状态机状态进行切换*/
	switch( DriveP6FSM )
	{
		case 	STATUS_NOT_READY_TO_SWITCH_ON	:		//当前状态机：初始化
		{
			//(*keb_p6.inverter_controlword := DISABLE_OPERATION;*)//初始化完成自动跳转
			break;
		}
		case 	STATUS_SWITCH_ON_DISABLED 	:	//当前状态机：伺服无故障
		{
			
			if ( G_Driver.Runrequest )	//软件使能控制
			{	
				DoubleRAM.inverter_controlword = SHUTDOWN;  
			}
			break;
		}
		case	STATUS_READY_TO_SWITCH_ON	:	//当前状态机：伺服准备好
		{	
			if ( G_Driver.Runrequest )	//软件使能控制
			{	
				DoubleRAM.inverter_controlword = SWITCH_ON;			
			}
			else
			{	
				DoubleRAM.inverter_controlword  = DISABLE_VOLTAGE;  
			}//封波  
			break;		
		}
		case	STATUS_SWITCHED_ON	:	//等待打开伺服使能
		{
			if ( G_Driver.Runrequest )	//软件使能控制
			{	DoubleRAM.inverter_controlword  = ENABLE_OPERATION; }
			else
			{ 	DoubleRAM.inverter_controlword  = SHUTDOWN;			}//抱闸动作	
			break;
		}
			
		case	STATUS_OPERATION_ENABLED	:
		{
			if ( ! G_Driver.Runrequest  ) 
			{	DoubleRAM.inverter_controlword   = DISABLE_OPERATION;	}//速度降为0，准备抱闸
			break;
		}
			
		case	STATUS_QUICK_STOP_ACTIVE	:
		{
			DoubleRAM.inverter_controlword	= DISABLE_VOLTAGE;
			break;
		}
			
		case	STATUS_FAULT_REACTION_ACTIVE	:
		{
			DoubleRAM.inverter_controlword	= DISABLE_VOLTAGE;
			break;
		}
		case	STATUS_FAULT	:
		{
			break;
		}
		default:
		{	
			DoubleRAM.inverter_controlword	= DISABLE_VOLTAGE;	
			break;
		}	
		
	}
//***********************下发驱动器复位使能*****************
//****移动到这里原因主要是因为驱动器自身报的故障，有些故障是不抱闸停机的，驱动器在未切换
//****至FAULT状态的情况下无法下发复位指令，所以导致有些驱动器故障复位指令下发不了******	
		PDC650_faultReset	=  G_Inverter_reset;	//后续增加其它对驱动器复位的条件
		if ( PDC650_faultReset != FALSE	)
		{    DoubleRAM.inverter_controlword	 |= 0x80;     }
		else
		{	 DoubleRAM.inverter_controlword	 &= ( ~(0x80) ); }

//**********待变桨系统切换状态后，解析出的对应速度下发给驱动器,
	if ( G_Driver.Runrequest )
	{
		DoubleRAM.ArmTargetVel  	= G_Driver.RefSpeed;		//位置模式下，下发这个速度驱动器不响应
		DoubleRAM.ArmTargetPos		= G_Driver.RefPosition;	    //后续需要在其它地方对范围做限制-180~180，位置模式下速度要做限幅		  
	}
  

}
