"""Deterministic development context policy; byte ceilings are not token counts.

Full evidence stays in the journal/store. Goal, permissions and latest complete
source observation are retained; oversized irreducible input fails before HTTP.
"""
import copy
import json

# Internal request-byte policy, including the complete specialist contract.
# This admits the real 11314-byte CLI/source positive control while still
# rejecting large unrelated context. Only provider usage can report tokens.
LOCAL_DEVELOPMENT_PROMPT_BYTES = 12000
REMOTE_DEVELOPMENT_PROMPT_BYTES = 24000

def packed_bytes(value,system):
    return len(system.encode())+len(json.dumps(value,ensure_ascii=False,allow_nan=False).encode())

def pack_development_input(value,system,max_bytes=LOCAL_DEVELOPMENT_PROMPT_BYTES):
    from .agent_runtime import AgentRuntimeError
    if type(max_bytes) is not int or not 6000<=max_bytes<=48000:
        raise ValueError('Invalid project prompt byte budget')
    packed=copy.deepcopy(value)
    before=packed_bytes(packed,system)
    task=packed.get('task',{})
    if 'payload' in task:
        task['repair_round']=task['payload'].get('repair_round',0)
        del task['payload']  # The exact assigned instruction is already explicit.
    memory=packed.get('project_memory',{})
    packed['project_memory']={'affected_sources':[
        {k:item[k] for k in ('path','sha256') if k in item}
        for item in memory.get('affected_sources',[]) if isinstance(item,dict)]}
    # Project-wide charter/evidence is not a substitute for this mission's goal.
    # Dependency outcomes remain explicit; large prior conversations/tool output
    # are retrieved only through actual authorized tools, not copied recursively.
    dependencies={}
    for key,item in packed.get('dependency_results',{}).items():
        if not isinstance(item,dict):
            dependencies[key]={'omitted':True,'reason':'non-object dependency excerpt'}
            continue
        data=item.get('data',{})
        compact={k:data[k] for k in ('passed','clean','affected_files','status') if k in data} if isinstance(data,dict) else {}
        dependencies[key]={'summary':str(item.get('summary',''))[:600],
            'task_status':item.get('task_status'),'data':compact,
            'details_in_persisted_task_result':True}
    packed['dependency_results']=dependencies
    scope=packed.get('operator_scope',{}).get('writable_paths',[])
    observations=packed.setdefault('tool_results',[])
    for observation in observations:
        if observation.get('name')!='list_files':continue
        result=observation.get('result',{})
        files=result.get('files',[])
        preferred=lambda item:any(item.get('path','').startswith(path) if path.endswith('/') else item.get('path')==path for path in scope)
        selected=sorted(files,key=lambda item:(not preferred(item),item.get('path','')))[:12]
        observation['result']={**result,'files':selected,'omitted_for_prompt':result.get('omitted_for_prompt',0)+len(files)-len(selected),
            'full_inventory_in_durable_tool_evidence':True}
    if packed_bytes(packed,system)>max_bytes:
        for item in dependencies.values():
            item.pop('summary',None)
            item['summary_omitted_for_prompt']=True
    if packed_bytes(packed,system)>max_bytes:
        packed['project_memory']={'source_metadata_in_durable_journal':True}
    dropped=[]
    while packed_bytes(packed,system)>max_bytes and len(observations)>1:
        dropped.append(observations.pop(0).get('id'))
    if packed_bytes(packed,system)>max_bytes:
        raise AgentRuntimeError('Mission goal, permissions and latest complete observation exceed project prompt byte budget; no model call started')
    return packed,{'policy':'development-selective-context-v1','budget_bytes':max_bytes,
        'before_bytes':before,'after_bytes':packed_bytes(packed,system),
        'removed_old_observation_ids':dropped,'charter_and_recursive_history_omitted':True,
        'token_quantity':'UNKNOWN before provider response; byte budget is project policy, not a tokenizer guarantee'}
